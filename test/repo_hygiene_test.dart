import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto_pkg;
import 'package:flutter_test/flutter_test.dart';
import 'package:yaml/yaml.dart';
import 'package:s3nomi_app/src/utils/web_runtime_config.dart';

import 'support/s3_mock_models.dart';

/// Parses the WASM binary Import Section (`sectionId == 2`) to extract the imported
/// shared `WebAssembly.Memory` `(flags, initialPages, maxPages)` limits directly from
/// `web/pkg/rust_lib_s3nomi_app_bg.wasm`.
({int flags, int initialPages, int? maxPages})? _readWasmImportedMemoryLimits(
  Uint8List wasmBytes,
) {
  if (wasmBytes.length < 8) return null;
  if (wasmBytes[0] != 0x00 ||
      wasmBytes[1] != 0x61 ||
      wasmBytes[2] != 0x73 ||
      wasmBytes[3] != 0x6D) {
    return null;
  }

  int offset = 8;
  int readUleb128() {
    int result = 0;
    int shift = 0;
    while (offset < wasmBytes.length) {
      final byte = wasmBytes[offset++];
      result |= (byte & 0x7F) << shift;
      if ((byte & 0x80) == 0) break;
      shift += 7;
    }
    return result;
  }

  String readName() {
    final len = readUleb128();
    final str = utf8.decode(wasmBytes.sublist(offset, offset + len));
    offset += len;
    return str;
  }

  while (offset < wasmBytes.length) {
    final sectionId = wasmBytes[offset++];
    final sectionSize = readUleb128();
    final sectionEnd = offset + sectionSize;
    if (sectionId == 2) {
      final importCount = readUleb128();
      for (int i = 0; i < importCount; i++) {
        readName();
        final fieldName = readName();
        final descKind = wasmBytes[offset++];
        if (descKind == 0x02) {
          final flags = readUleb128();
          final initial = readUleb128();
          final hasMax = (flags & 0x01) != 0;
          final max = hasMax ? readUleb128() : null;
          if (fieldName == 'memory') {
            return (flags: flags, initialPages: initial, maxPages: max);
          }
        } else if (descKind == 0x00) {
          readUleb128();
        } else if (descKind == 0x01) {
          offset++;
          final tFlags = readUleb128();
          readUleb128();
          if ((tFlags & 0x01) != 0) readUleb128();
        } else if (descKind == 0x03) {
          offset += 2;
        }
      }
    }
    offset = sectionEnd;
  }
  return null;
}

const List<String> _kOobHashSourcePaths = <String>[
  'rust/s3nomi_oob_wasm/Cargo.toml',
  'rust/s3nomi_oob_wasm/Cargo.lock',
  'rust/s3nomi_oob_wasm/src/lib.rs',
  'rust/s3nomi_oob_wasm/src/error.rs',
  'rust/s3nomi_oob_wasm/src/reader.rs',
  'rust/s3nomi_oob_wasm/src/seeds.rs',
  'rust/s3nomi_oob_wasm/src/share_capsule.rs',
  'rust/s3nomi_oob_wasm/src/wasm_api.rs',
  'rust/patches/ant-core/Cargo.toml',
  'rust/patches/ant-core/src/browser.rs',
  'rust/patches/ant-core/src/browser/wasm_transport.rs',
];

int _computeExpectedOobRustContentHash() {
  int h = 0x811c9dc5;
  for (final rel in _kOobHashSourcePaths) {
    final bytes = File(rel).readAsBytesSync();
    for (final b in bytes) {
      if (b != 0x0d) {
        h = ((h ^ b) * 0x01000193) & 0xffffffff;
      }
    }
    h = ((h ^ 0xff) * 0x01000193) & 0xffffffff;
  }
  return h >= 0x80000000 ? h - 0x100000000 : h;
}

({
  int contentHash,
  Set<String> exportedFuncs,
  List<String> importedFuncs,
  List<int> memoryFlags,
})
_inspectOobWasmBinary(Uint8List wasmBytes) {
  expect(wasmBytes.length, greaterThanOrEqualTo(8));
  expect(
    wasmBytes.sublist(0, 8),
    equals(<int>[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
  );

  int offset = 8;
  int readUleb128() {
    int result = 0;
    int shift = 0;
    while (offset < wasmBytes.length) {
      final byte = wasmBytes[offset++];
      result |= (byte & 0x7f) << shift;
      if ((byte & 0x80) == 0) break;
      shift += 7;
    }
    return result;
  }

  int readSleb128I32() {
    int result = 0;
    int shift = 0;
    while (offset < wasmBytes.length) {
      final byte = wasmBytes[offset++];
      result |= (byte & 0x7f) << shift;
      shift += 7;
      if ((byte & 0x80) == 0) {
        if (shift < 32 && (byte & 0x40) != 0) {
          result |= -(1 << shift);
        }
        result &= 0xffffffff;
        if (result >= 0x80000000) {
          result -= 0x100000000;
        }
        return result;
      }
    }
    throw StateError('Truncated SLEB128 in OOB WASM binary');
  }

  String readName() {
    final len = readUleb128();
    final str = utf8.decode(
      wasmBytes.sublist(offset, offset + len),
      allowMalformed: true,
    );
    offset += len;
    return str;
  }

  int importedFuncCount = 0;
  final importedFuncs = <String>[];
  final memoryFlags = <int>[];
  final exportedFuncs = <String, int>{};
  int? codeSectionStart;

  while (offset < wasmBytes.length) {
    final sectionId = wasmBytes[offset++];
    final sectionSize = readUleb128();
    final sectionEnd = offset + sectionSize;
    if (sectionId == 2) {
      final count = readUleb128();
      for (int i = 0; i < count; i++) {
        readName();
        final impName = readName();
        final kind = wasmBytes[offset++];
        if (kind == 0) {
          importedFuncCount++;
          readUleb128();
          importedFuncs.add(impName);
        } else if (kind == 1) {
          offset++;
          final tFlags = readUleb128();
          readUleb128();
          if ((tFlags & 0x01) != 0) readUleb128();
        } else if (kind == 2) {
          final flags = readUleb128();
          readUleb128();
          if ((flags & 0x01) != 0) readUleb128();
          memoryFlags.add(flags);
        } else if (kind == 3) {
          offset += 2;
        } else if (kind == 4) {
          offset++;
          readUleb128();
        }
      }
    } else if (sectionId == 5) {
      final count = readUleb128();
      for (int i = 0; i < count; i++) {
        final flags = readUleb128();
        readUleb128();
        if ((flags & 0x01) != 0) readUleb128();
        memoryFlags.add(flags);
      }
    } else if (sectionId == 7) {
      final count = readUleb128();
      for (int i = 0; i < count; i++) {
        final name = readName();
        final kind = wasmBytes[offset++];
        final idx = readUleb128();
        if (kind == 0) {
          exportedFuncs[name] = idx;
        }
      }
    } else if (sectionId == 10) {
      codeSectionStart = offset;
    }
    offset = sectionEnd;
  }

  final hashFnIdx = exportedFuncs['s3nomi_oob_get_rust_content_hash'];
  expect(
    hashFnIdx,
    isNotNull,
    reason: 'web/pkg-oob/s3nomi_oob_wasm_bg.wasm must export s3nomi_oob_get_rust_content_hash',
  );
  expect(codeSectionStart, isNotNull);

  final targetBodyIdx = hashFnIdx! - importedFuncCount;
  offset = codeSectionStart!;
  final bodyCount = readUleb128();
  int? contentHash;
  for (int i = 0; i < bodyCount; i++) {
    final bodyLen = readUleb128();
    final bodyEnd = offset + bodyLen;
    if (i == targetBodyIdx) {
      final localDeclCount = readUleb128();
      for (int l = 0; l < localDeclCount; l++) {
        readUleb128();
        offset++;
      }
      expect(wasmBytes[offset++], equals(0x41));
      contentHash = readSleb128I32();
      expect(wasmBytes[offset++], equals(0x0b));
      expect(offset, equals(bodyEnd));
      break;
    }
    offset = bodyEnd;
  }
  expect(contentHash, isNotNull);

  return (
    contentHash: contentHash!,
    exportedFuncs: exportedFuncs.keys.toSet(),
    importedFuncs: importedFuncs,
    memoryFlags: memoryFlags,
  );
}

typedef _NamedConf = (String, String);

const List<String> _kCheckedRepoPathRoots = <String>[
  'lib/',
  'rust/',
  'rust_builder/',
  'test/',
  'integration_test/',
  'test_driver/',
  'tool/',
  'scripts/',
  'deploy/',
  'web/',
  'ios/',
  'macos/',
  'android/',
  'linux/',
  'windows/',
  '.github/',
];

const List<String> _kEphemeralBuildPrefixes = <String>[
  'build/',
  'rust/target/',
  'rust/s3nomi_oob_wasm/target/',
  '.dart_tool/',
];

final Map<String, ({Set<String> allEntries, Set<String> directories})>
_kRepoIndexCache =
    <String, ({Set<String> allEntries, Set<String> directories})>{};

({Set<String> allEntries, Set<String> directories}) _getRepoEntryIndex(
  Directory repoRoot,
) {
  final rootKey = repoRoot.absolute.path.replaceAll('\\', '/');
  final cached = _kRepoIndexCache[rootKey];
  if (cached != null) return cached;

  final allEntries = <String>{};
  final directories = <String>{};

  void walk(Directory dir, String relPrefix) {
    for (final entity in dir.listSync(followLinks: false)) {
      final name = entity.uri.pathSegments
          .where((s) => s.isNotEmpty)
          .lastOrNull;
      if (name == null || name == '.git') continue;
      final rel = relPrefix.isEmpty ? name : '$relPrefix/$name';
      if (_isEphemeralBuildPath(rel)) continue;
      allEntries.add(rel);
      if (entity is Directory) {
        directories.add(rel);
        walk(entity, rel);
      }
    }
  }

  walk(repoRoot, '');
  final index = (allEntries: allEntries, directories: directories);
  _kRepoIndexCache[rootKey] = index;
  return index;
}

bool _isRepoPathBoundaryChar(String ch) {
  final code = ch.codeUnitAt(0);
  final isUpper = code >= 0x41 && code <= 0x5A;
  final isLower = code >= 0x61 && code <= 0x7A;
  final isDigit = code >= 0x30 && code <= 0x39;
  return !(isUpper ||
      isLower ||
      isDigit ||
      ch == '_' ||
      ch == '.' ||
      ch == '/' ||
      ch == r'\' ||
      ch == r'$' ||
      ch == '-');
}

/// Extracts repo-rooted path tokens (`lib/...`, `rust/...`, `rust_builder/...`, etc.)
/// along with their character offsets within `text`, while tracking balanced nested
/// `{a,{b,c}}` braces and `<placeholder>` segments and stopping cleanly at quotes (`'`, `"`),
/// backticks, parentheses, brackets, or top-level commas/semicolons.
List<({String token, int offset})> _extractRepoPathTokensWithOffsets(
  String text,
) {
  final results = <({String token, int offset})>[];
  int i = 0;
  while (i < text.length) {
    if (i > 0 && !_isRepoPathBoundaryChar(text[i - 1])) {
      i++;
      continue;
    }

    int start = i;
    if (text.startsWith('./', start)) {
      start += 2;
    }

    String? matchedRoot;
    for (final root in _kCheckedRepoPathRoots) {
      if (text.startsWith(root, start)) {
        matchedRoot = root;
        break;
      }
    }
    if (matchedRoot == null) {
      i++;
      continue;
    }

    int pos = start + matchedRoot.length;
    int braceDepth = 0;
    while (pos < text.length) {
      final ch = text[pos];
      if (ch == ' ' ||
          ch == '\t' ||
          ch == '\r' ||
          ch == '\n' ||
          ch == '`' ||
          ch == '"' ||
          ch == "'" ||
          ch == '(' ||
          ch == ')' ||
          ch == '[' ||
          ch == ']') {
        break;
      }
      if ((ch == ',' || ch == ';') && braceDepth == 0) {
        break;
      }
      if (ch == '<') {
        final closeAngle = text.indexOf('>', pos + 1);
        if (closeAngle == -1) break;
        final inner = text.substring(pos + 1, closeAngle);
        if (inner.isEmpty ||
            inner.contains(
              RegExp(
                r'[\s`"'
                "'"
                r']',
              ),
            )) {
          break;
        }
        pos = closeAngle + 1;
        continue;
      }
      if (ch == '>') {
        break;
      }
      if (ch == '{') {
        braceDepth++;
      } else if (ch == '}') {
        if (braceDepth == 0) break;
        braceDepth--;
      }
      pos++;
    }

    results.add((token: text.substring(start, pos), offset: start));
    i = pos;
  }
  return results;
}

List<String> _extractRepoPathTokens(String text) =>
    _extractRepoPathTokensWithOffsets(text).map((e) => e.token).toList();

/// Expands balanced `{a,b,...}` (including nested `{a,{b,c}}`) brace expressions while
/// skipping `${VAR}` shell variable substitutions.
List<String> _expandBraceExpressions(String input) {
  int openIdx = -1;
  for (int k = 0; k < input.length; k++) {
    if (input[k] == '{' && (k == 0 || input[k - 1] != r'$')) {
      openIdx = k;
      break;
    }
  }
  if (openIdx == -1) return <String>[input];

  int depth = 0;
  int closeIdx = -1;
  final parts = <String>[];
  int segStart = openIdx + 1;
  for (int i = openIdx; i < input.length; i++) {
    if (input[i] == r'$' && i + 1 < input.length && input[i + 1] == '{') {
      final varClose = input.indexOf('}', i + 2);
      if (varClose != -1) {
        i = varClose;
        continue;
      }
    }
    final ch = input[i];
    if (ch == '{') {
      depth++;
    } else if (ch == '}') {
      depth--;
      if (depth == 0) {
        parts.add(input.substring(segStart, i));
        closeIdx = i;
        break;
      }
    } else if (ch == ',' && depth == 1) {
      parts.add(input.substring(segStart, i));
      segStart = i + 1;
    }
  }
  if (closeIdx == -1 || parts.length < 2) {
    return <String>[input];
  }

  final prefix = input.substring(0, openIdx);
  final suffix = input.substring(closeIdx + 1);
  final expanded = <String>[];
  for (final part in parts) {
    expanded.addAll(_expandBraceExpressions('$prefix$part$suffix'));
  }
  return expanded;
}

String _normalizeDocRepoCandidate(
  String raw, {
  bool isExplicitLinkDestination = false,
}) {
  var candidate = raw.trim().replaceAll('\\', '/');
  if (!isExplicitLinkDestination) {
    while (candidate.isNotEmpty &&
        (candidate.endsWith(',') ||
            candidate.endsWith(';') ||
            candidate.endsWith("'") ||
            candidate.endsWith('"') ||
            candidate.endsWith(')'))) {
      candidate = candidate.substring(0, candidate.length - 1);
    }
    if (candidate.endsWith('.') && !candidate.endsWith('..')) {
      candidate = candidate.substring(0, candidate.length - 1);
    }
  }
  final hashIdx = candidate.indexOf('#');
  if (hashIdx != -1) {
    candidate = candidate.substring(0, hashIdx);
  }
  if (!isExplicitLinkDestination) {
    candidate = candidate.replaceFirst(RegExp(r'::[A-Za-z0-9_]+$'), '');
    candidate = candidate.replaceFirst(RegExp(r':\d+(?:-\d+)?$'), '');
  }
  while (candidate.startsWith('./')) {
    candidate = candidate.substring(2);
  }
  return candidate;
}

int _findExactBacktickRun(String line, int searchFrom, int targetLen) {
  int j = searchFrom;
  while (j < line.length) {
    if (line[j] != '`') {
      j++;
      continue;
    }
    int runLen = 1;
    while (j + runLen < line.length && line[j + runLen] == '`') {
      runLen++;
    }
    if (runLen == targetLen) {
      return j;
    }
    j += runLen;
  }
  return -1;
}

bool _isEphemeralBuildPath(String normalized) {
  for (final prefix in _kEphemeralBuildPrefixes) {
    if (normalized == prefix.substring(0, prefix.length - 1) ||
        normalized.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

/// Compiles a glob / `<placeholder>` / `$VAR` path pattern into an anchored regular expression
/// matched against real repository entries so broken suffixes/prefixes like
/// `lib/src/l10n/app_nonexistent_*.dart`, `rust/src/**/fake.rs`, or `test/<suite>_bad.dart` fail.
RegExp _compileRepoGlobPattern(String pattern) {
  var p = pattern;
  if (p.endsWith('/') && p.length > 1) {
    p = p.substring(0, p.length - 1);
  }
  final buf = StringBuffer('^');
  int i = 0;
  while (i < p.length) {
    if (p.startsWith('/**/', i)) {
      buf.write('(?:/|/.+/)');
      i += 4;
      continue;
    }
    if (p.startsWith('/**', i) && i + 3 == p.length) {
      buf.write('/.+');
      i += 3;
      continue;
    }
    if (p.startsWith('**', i)) {
      buf.write('.*');
      i += 2;
      continue;
    }
    final ch = p[i];
    if (ch == '*') {
      buf.write('[^/]*');
      i++;
      continue;
    }
    if (ch == '?') {
      buf.write('[^/]');
      i++;
      continue;
    }
    if (ch == '<') {
      final closeIdx = p.indexOf('>', i + 1);
      if (closeIdx != -1) {
        buf.write('[^/]+');
        i = closeIdx + 1;
        continue;
      }
    }
    if (ch == r'$') {
      if (i + 1 < p.length && p[i + 1] == '{') {
        final closeBrace = p.indexOf('}', i + 2);
        if (closeBrace != -1) {
          buf.write('[^/]+');
          i = closeBrace + 1;
          continue;
        }
      } else {
        final varMatch = RegExp(r'^\$[A-Za-z_][A-Za-z0-9_]*')
            .firstMatch(p.substring(i));
        if (varMatch != null) {
          buf.write('[^/]+');
          i += varMatch.group(0)!.length;
          continue;
        }
      }
    }
    buf.write(RegExp.escape(ch));
    i++;
  }
  buf.write(r'$');
  return RegExp(buf.toString());
}

bool _isExemptSiblingS3nomiTarget(String target) {
  final norm = target.trim().replaceAll('\\', '/').split('#').first;
  final m = RegExp(r'^(?:\.\./){1,3}s3nomi(?:/(.*))?$').firstMatch(norm);
  if (m == null) return false;
  final rest = m.group(1);
  if (rest == null || rest.isEmpty) return true;
  final trimmedRest = rest.endsWith('/') && rest.length > 1
      ? rest.substring(0, rest.length - 1)
      : rest;
  final segs = trimmedRest.split('/');
  return !segs.any((s) => s.isEmpty || s == '.' || s == '..');
}

void _verifyCandidateRepoPath({
  required Directory repoRoot,
  required String docName,
  required int lineNumber,
  required String rawToken,
  required List<String> errors,
  bool isExplicitLinkDestination = false,
}) {
  if (_isExemptSiblingS3nomiTarget(rawToken)) {
    return;
  }
  final normalized = _normalizeDocRepoCandidate(
    rawToken,
    isExplicitLinkDestination: isExplicitLinkDestination,
  );
  if (normalized.isEmpty || _isEphemeralBuildPath(normalized)) {
    return;
  }

  if (normalized.startsWith('/')) {
    errors.add(
      '$docName:$lineNumber root-leading slash path "$rawToken" is not a valid relative repository path',
    );
    return;
  }

  final segTarget = normalized.endsWith('/') && normalized.length > 1
      ? normalized.substring(0, normalized.length - 1)
      : normalized;
  final segments = segTarget.split('/');
  if (segments.any((s) => s.isEmpty || s == '.' || s == '..')) {
    errors.add(
      '$docName:$lineNumber disallowed empty/dot/parent traversal in path "$rawToken"',
    );
    return;
  }

  for (final expanded in _expandBraceExpressions(normalized)) {
    if (_isEphemeralBuildPath(expanded)) continue;

    final withoutShellVars = expanded.replaceAll(
      RegExp(r'\$\{[A-Za-z_][A-Za-z0-9_]*\}'),
      '',
    );
    if (withoutShellVars.contains('{') || withoutShellVars.contains('}')) {
      errors.add(
        '$docName:$lineNumber unbalanced brace expression in path "$rawToken"',
      );
      continue;
    }

    final dynamicIdx = expanded.indexOf(RegExp(r'[*?<$]'));
    if (dynamicIdx != -1) {
      final beforeDynamic = expanded.substring(0, dynamicIdx);
      final lastSlash = beforeDynamic.lastIndexOf('/');
      final staticDirRel = lastSlash == -1
          ? ''
          : beforeDynamic.substring(0, lastSlash);
      if (staticDirRel.isEmpty) {
        errors.add(
          '$docName:$lineNumber wildcard/template path "$rawToken" lacks a concrete directory prefix',
        );
        continue;
      }
      final index = _getRepoEntryIndex(repoRoot);
      if (!index.directories.contains(staticDirRel)) {
        errors.add(
          '$docName:$lineNumber directory "$staticDirRel" (from "$rawToken") does not exist',
        );
        continue;
      }

      final globRegex = _compileRepoGlobPattern(expanded);
      final candidatePool = expanded.endsWith('/')
          ? index.directories
          : index.allEntries;
      final hasMatch = candidatePool.any(globRegex.hasMatch);
      if (!hasMatch) {
        errors.add(
          '$docName:$lineNumber pattern "$expanded" (from "$rawToken") matched 0 repository paths',
        );
      }
      continue;
    }

    final trimmed = expanded.endsWith('/') && expanded.length > 1
        ? expanded.substring(0, expanded.length - 1)
        : expanded;
    final resolvedPath = '${repoRoot.path}/$trimmed';
    final entityType = FileSystemEntity.typeSync(
      resolvedPath,
      followLinks: false,
    );
    if (entityType == FileSystemEntityType.notFound) {
      errors.add(
        '$docName:$lineNumber referenced path "$expanded" (from "$rawToken") does not exist',
      );
    } else if (expanded.endsWith('/') &&
        entityType != FileSystemEntityType.directory) {
      errors.add(
        '$docName:$lineNumber trailing-slash path "$expanded" is not a directory',
      );
    }
  }
}

void _verifyMarkdownLinkDestination({
  required Directory repoRoot,
  required String docName,
  required int lineNumber,
  required String rawDestination,
  required List<String> errors,
}) {
  final target = rawDestination.trim();
  if (target.isEmpty ||
      target.startsWith('#') ||
      target.startsWith('http://') ||
      target.startsWith('https://') ||
      target.startsWith('mailto:') ||
      _isExemptSiblingS3nomiTarget(target)) {
    return;
  }
  final hashIdx = target.indexOf('#');
  final pathOnly = hashIdx == -1 ? target : target.substring(0, hashIdx);
  if (RegExp(r'[*?{}<>$]').hasMatch(pathOnly)) {
    errors.add(
      '$docName:$lineNumber clickable Markdown link destination "$target" must not contain globs, braces, or placeholders',
    );
    return;
  }
  _verifyCandidateRepoPath(
    repoRoot: repoRoot,
    docName: docName,
    lineNumber: lineNumber,
    rawToken: target,
    errors: errors,
    isExplicitLinkDestination: true,
  );
}

/// Consumes optional whitespace and an optional CommonMark §6.3 `"..."` / `'...'` / `(...)`
/// link title starting immediately after a parsed inline link destination, returning the
/// index of the closing `')'` of `[label](...)`, or `-1` if invalid trailing text is present.
int _consumeOptionalLinkTitleAndClosingParen(String prose, int afterDest) {
  if (afterDest < prose.length && prose[afterDest] == ')') {
    return afterDest;
  }
  if (afterDest >= prose.length ||
      (prose[afterDest] != ' ' &&
          prose[afterDest] != '\t' &&
          prose[afterDest] != '\n')) {
    return -1;
  }
  int rest = afterDest;
  while (rest < prose.length &&
      (prose[rest] == ' ' || prose[rest] == '\t' || prose[rest] == '\n')) {
    rest++;
  }
  if (rest < prose.length && prose[rest] == ')') {
    return rest;
  }
  if (rest < prose.length &&
      (prose[rest] == '"' || prose[rest] == "'" || prose[rest] == '(')) {
    final openDelim = prose[rest];
    final closeQuote = openDelim == '(' ? ')' : openDelim;
    rest++;
    while (rest < prose.length && prose[rest] != closeQuote) {
      if (prose[rest] == r'\') {
        rest += 2;
        continue;
      }
      if (openDelim == '(' && prose[rest] == '(') {
        return -1;
      }
      rest++;
    }
    if (rest >= prose.length || prose[rest] != closeQuote) {
      return -1;
    }
    rest++;
    while (rest < prose.length &&
        (prose[rest] == ' ' || prose[rest] == '\t' || prose[rest] == '\n')) {
      rest++;
    }
    if (rest < prose.length && prose[rest] == ')') {
      return rest;
    }
  }
  return -1;
}

final RegExp _kHtmlHrefTagPattern = RegExp(
  r'<(?:a|area|link)\b(?:[^>"'
  "'"
  r']|"[^"]*"|'
  "'[^']*'"
  r')*?\bhref\s*=\s*(?:"([^"]*)"|'
  "'([^']*)'"
  r'|([^\s>"'
  "'"
  r']+))',
  caseSensitive: false,
);

final RegExp _kHtmlSrcTagPattern = RegExp(
  r'<(?:img|source|video|audio|iframe|embed)\b(?:[^>"'
  "'"
  r']|"[^"]*"|'
  "'[^']*'"
  r')*?\bsrc\s*=\s*(?:"([^"]*)"|'
  "'([^']*)'"
  r'|([^\s>"'
  "'"
  r']+))',
  caseSensitive: false,
);

final RegExp _kHtmlSrcsetTagPattern = RegExp(
  r'<(?:img|source)\b(?:[^>"'
  "'"
  r']|"[^"]*"|'
  "'[^']*'"
  r')*?\bsrcset\s*=\s*(?:"([^"]*)"|'
  "'([^']*)'"
  r')',
  caseSensitive: false,
);

/// Parses inline `[label](dest)` and image `![alt](dest)` links as well as raw HTML
/// `<a href="...">` / `<img src="...">` links across (possibly multi-line) prose.
void _scanMarkdownLinksInProseBlock({
  required Directory repoRoot,
  required String docName,
  required String prose,
  required List<int> offsetLineNumbers,
  required Map<String, ({String destination, int lineNumber})> refDefinitions,
  required List<({String refKey, int lineNumber})> unresolvedRefs,
  required List<String> errors,
  bool scanRawHtmlLinks = true,
}) {
  int lineAt(int offset) {
    if (offsetLineNumbers.isEmpty) return 1;
    final clamped = offset.clamp(0, offsetLineNumbers.length - 1);
    return offsetLineNumbers[clamped];
  }

  // Mask inline HTML comments (`<!-- ... -->`) with equal-length spaces so `offsetLineNumbers` stays 1:1.
  prose = prose.replaceAllMapped(
    RegExp(r'<!--[\s\S]*?-->'),
    (m) => ' ' * (m.end - m.start),
  );

  if (scanRawHtmlLinks) {
    for (final pattern in <RegExp>[_kHtmlHrefTagPattern, _kHtmlSrcTagPattern]) {
      for (final m in pattern.allMatches(prose)) {
        final rawAttr = (m.group(1) ?? m.group(2) ?? m.group(3) ?? '')
            .replaceAll('&amp;', '&');
        _verifyMarkdownLinkDestination(
          repoRoot: repoRoot,
          docName: docName,
          lineNumber: lineAt(m.start),
          rawDestination: rawAttr,
          errors: errors,
        );
      }
    }
    for (final m in _kHtmlSrcsetTagPattern.allMatches(prose)) {
      final rawSrcset = (m.group(1) ?? m.group(2) ?? '').replaceAll(
        '&amp;',
        '&',
      );
      for (final entry in rawSrcset.split(',')) {
        final trimmed = entry.trim();
        if (trimmed.isEmpty) continue;
        final urlPart = trimmed.split(RegExp(r'\s+')).first;
        _verifyMarkdownLinkDestination(
          repoRoot: repoRoot,
          docName: docName,
          lineNumber: lineAt(m.start),
          rawDestination: urlPart,
          errors: errors,
        );
      }
    }
  }

  int i = 0;
  while (i < prose.length) {
    if (prose[i] == r'\') {
      i += 2;
      continue;
    }
    int bracketStart = -1;
    if (prose[i] == '!' && i + 1 < prose.length && prose[i + 1] == '[') {
      bracketStart = i + 1;
    } else if (prose[i] == '[') {
      bracketStart = i;
    }
    if (bracketStart == -1) {
      i++;
      continue;
    }

    final linkLine = lineAt(i);
    int depth = 0;
    int closeBracket = -1;
    for (int j = bracketStart; j < prose.length; j++) {
      if (prose[j] == r'\') {
        j++;
        continue;
      }
      if (prose[j] == '[') {
        depth++;
      } else if (prose[j] == ']') {
        depth--;
        if (depth == 0) {
          closeBracket = j;
          break;
        }
      }
    }
    if (closeBracket == -1) {
      i = bracketStart + 1;
      continue;
    }

    final afterClose = closeBracket + 1;
    if (afterClose < prose.length && prose[afterClose] == '(') {
      int pos = afterClose + 1;
      while (pos < prose.length &&
          (prose[pos] == ' ' || prose[pos] == '\t' || prose[pos] == '\n')) {
        pos++;
      }
      String? destination;
      int endParen = -1;
      if (pos < prose.length && prose[pos] == '<') {
        int k = pos + 1;
        int closeAngle = -1;
        while (k < prose.length) {
          if (prose[k] == r'\') {
            k += 2;
            continue;
          }
          if (prose[k] == '\n' || prose[k] == '\r' || prose[k] == '<') {
            break;
          }
          if (prose[k] == '>') {
            closeAngle = k;
            break;
          }
          k++;
        }
        if (closeAngle != -1) {
          destination = prose.substring(pos + 1, closeAngle);
          endParen = _consumeOptionalLinkTitleAndClosingParen(
            prose,
            closeAngle + 1,
          );
        }
      } else {
        final destStart = pos;
        int parenDepth = 0;
        while (pos < prose.length) {
          final ch = prose[pos];
          if (ch == r'\') {
            pos += 2;
            continue;
          }
          if (ch == '(') {
            parenDepth++;
            pos++;
            continue;
          }
          if (ch == ')') {
            if (parenDepth == 0) {
              destination = prose.substring(destStart, pos);
              endParen = pos;
              break;
            }
            parenDepth--;
            pos++;
            continue;
          }
          if (ch == ' ' || ch == '\t' || ch == '\n') {
            destination = prose.substring(destStart, pos);
            endParen = _consumeOptionalLinkTitleAndClosingParen(prose, pos);
            break;
          }
          pos++;
        }
      }

      if (destination != null && endParen != -1) {
        _verifyMarkdownLinkDestination(
          repoRoot: repoRoot,
          docName: docName,
          lineNumber: linkLine,
          rawDestination: destination,
          errors: errors,
        );
        // Recursively scan nested image/link syntax inside outer clickable badge labels
        // such as `[![Diagram](web/missing.svg)](https://s3nomi.net)`.
        if (prose[i] != '!' && closeBracket > bracketStart + 1) {
          _scanMarkdownLinksInProseBlock(
            repoRoot: repoRoot,
            docName: docName,
            prose: prose.substring(bracketStart + 1, closeBracket),
            offsetLineNumbers: offsetLineNumbers.sublist(
              bracketStart + 1,
              closeBracket,
            ),
            refDefinitions: refDefinitions,
            unresolvedRefs: unresolvedRefs,
            errors: errors,
            scanRawHtmlLinks: false,
          );
        }
        i = endParen + 1;
        continue;
      }
    } else if (afterClose < prose.length && prose[afterClose] == '[') {
      final closeRef = prose.indexOf(']', afterClose + 1);
      if (closeRef != -1 &&
          !prose.substring(afterClose + 1, closeRef).contains('[')) {
        final rawRef = prose.substring(afterClose + 1, closeRef).trim();
        final effectiveLabel = rawRef.isEmpty
            ? prose.substring(bracketStart + 1, closeBracket).trim()
            : rawRef;
        if (effectiveLabel.isNotEmpty) {
          unresolvedRefs.add((
            refKey: effectiveLabel.toLowerCase().replaceAll(
              RegExp(r'\s+'),
              ' ',
            ),
            lineNumber: linkLine,
          ));
        }
        if (prose[i] != '!' && closeBracket > bracketStart + 1) {
          _scanMarkdownLinksInProseBlock(
            repoRoot: repoRoot,
            docName: docName,
            prose: prose.substring(bracketStart + 1, closeBracket),
            offsetLineNumbers: offsetLineNumbers.sublist(
              bracketStart + 1,
              closeBracket,
            ),
            refDefinitions: refDefinitions,
            unresolvedRefs: unresolvedRefs,
            errors: errors,
            scanRawHtmlLinks: false,
          );
        }
        i = closeRef + 1;
        continue;
      }
    }

    i = bracketStart + 1;
  }
}

/// Scans `markdown` for broken relative Markdown links (`[label](target)`, `![alt](target)`,
/// and `[ref]: target` definitions) and nonexistent repository paths (`lib/...`, `rust/...`,
/// `rust_builder/...`, `test/...`, `integration_test/...`, `test_driver/...`, `tool/...`,
/// `scripts/...`, `deploy/...`, `web/...`, `ios/...`, `macos/...`, `android/...`, `linux/...`,
/// `windows/...`, `.github/...`) across inline backticks and fenced code blocks (`30.22`).
List<String> collectBrokenMarkdownDocPaths({
  required Directory repoRoot,
  required String docName,
  required String markdown,
}) {
  final errors = <String>[];
  final lines = const LineSplitter().convert(markdown);
  String? activeFenceMarker;
  int activeFenceQuoteDepth = 0;

  final rawParagraphBuffer = StringBuffer();
  final rawParagraphLineOffsets = <int>[];
  int? currentProseQuoteDepth;
  final refDefinitions = <String, ({String destination, int lineNumber})>{};
  final referencedKeys = <({String refKey, int lineNumber})>[];

  void flushProseParagraph() {
    if (rawParagraphLineOffsets.isEmpty) return;
    var rawParagraph = rawParagraphBuffer.toString();
    var paragraphLineOffsets = List<int>.from(rawParagraphLineOffsets);

    int? tryMatchLineEnd(String s, int from) {
      int p = from;
      while (p < s.length && (s[p] == ' ' || s[p] == '\t')) {
        p++;
      }
      if (p == s.length) return p;
      if (s[p] == '\n') return p + 1;
      return null;
    }

    int? tryConsumeTitleToLineEnd(String s, int titleStart) {
      if (titleStart >= s.length) return null;
      final openDelim = s[titleStart];
      if (openDelim != '"' && openDelim != "'" && openDelim != '(') {
        return null;
      }
      final closeDelim = openDelim == '(' ? ')' : openDelim;
      int t = titleStart + 1;
      while (t < s.length && s[t] != closeDelim) {
        if (s[t] == r'\') {
          t += 2;
          continue;
        }
        if (openDelim == '(' && s[t] == '(') {
          return null;
        }
        t++;
      }
      if (t >= s.length || s[t] != closeDelim) return null;
      return tryMatchLineEnd(s, t + 1);
    }

    // CommonMark §4.7: consume leading link reference definitions (`[label]: dest "title"`),
    // including multi-line labels/destinations/titles and spaced `<...>` destinations.
    int defStart = 0;
    while (defStart < rawParagraph.length) {
      int p = defStart;
      int indent = 0;
      while (p < rawParagraph.length && rawParagraph[p] == ' ' && indent < 3) {
        p++;
        indent++;
      }
      if (p >= rawParagraph.length ||
          rawParagraph[p] != '[' ||
          (p + 1 < rawParagraph.length && rawParagraph[p + 1] == '^')) {
        break;
      }
      int k = p + 1;
      int closeLabel = -1;
      while (k < rawParagraph.length) {
        if (rawParagraph[k] == r'\') {
          k += 2;
          continue;
        }
        if (rawParagraph[k] == '[') break;
        if (rawParagraph[k] == ']') {
          closeLabel = k;
          break;
        }
        k++;
      }
      if (closeLabel == -1 ||
          closeLabel + 1 >= rawParagraph.length ||
          rawParagraph[closeLabel + 1] != ':') {
        break;
      }
      final normLabel = rawParagraph
          .substring(p + 1, closeLabel)
          .trim()
          .toLowerCase()
          .replaceAll(RegExp(r'\s+'), ' ');
      if (normLabel.isEmpty || normLabel.length > 999) {
        break;
      }

      int pos = closeLabel + 2;
      while (pos < rawParagraph.length &&
          (rawParagraph[pos] == ' ' || rawParagraph[pos] == '\t')) {
        pos++;
      }
      if (pos < rawParagraph.length && rawParagraph[pos] == '\n') {
        pos++;
        while (pos < rawParagraph.length &&
            (rawParagraph[pos] == ' ' || rawParagraph[pos] == '\t')) {
          pos++;
        }
      }
      if (pos >= rawParagraph.length || rawParagraph[pos] == '\n') {
        break;
      }

      final destLine = paragraphLineOffsets[pos];
      String? dest;
      int afterDest = -1;
      if (rawParagraph[pos] == '<') {
        int d = pos + 1;
        int closeAngle = -1;
        while (d < rawParagraph.length) {
          if (rawParagraph[d] == r'\') {
            d += 2;
            continue;
          }
          if (rawParagraph[d] == '\n' ||
              rawParagraph[d] == '\r' ||
              rawParagraph[d] == '<') {
            break;
          }
          if (rawParagraph[d] == '>') {
            closeAngle = d;
            break;
          }
          d++;
        }
        if (closeAngle == -1) break;
        dest = rawParagraph.substring(pos + 1, closeAngle);
        afterDest = closeAngle + 1;
      } else {
        int d = pos;
        int parenDepth = 0;
        bool invalidParen = false;
        while (d < rawParagraph.length) {
          final ch = rawParagraph[d];
          if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') break;
          if (ch == r'\') {
            d += 2;
            continue;
          }
          if (ch == '(') {
            parenDepth++;
          } else if (ch == ')') {
            if (parenDepth == 0) {
              invalidParen = true;
              break;
            }
            parenDepth--;
          }
          d++;
        }
        if (invalidParen || parenDepth != 0 || d == pos) break;
        dest = rawParagraph.substring(pos, d);
        afterDest = d;
      }

      int? nextStart;
      final lineEndAfterDest = tryMatchLineEnd(rawParagraph, afterDest);
      if (lineEndAfterDest != null) {
        nextStart = lineEndAfterDest;
        if (lineEndAfterDest < rawParagraph.length) {
          int tPos = lineEndAfterDest;
          while (tPos < rawParagraph.length &&
              (rawParagraph[tPos] == ' ' || rawParagraph[tPos] == '\t')) {
            tPos++;
          }
          final endWithNextLineTitle = tryConsumeTitleToLineEnd(
            rawParagraph,
            tPos,
          );
          if (endWithNextLineTitle != null) {
            nextStart = endWithNextLineTitle;
          }
        }
      } else if (afterDest < rawParagraph.length &&
          (rawParagraph[afterDest] == ' ' || rawParagraph[afterDest] == '\t')) {
        int tPos = afterDest;
        while (tPos < rawParagraph.length &&
            (rawParagraph[tPos] == ' ' || rawParagraph[tPos] == '\t')) {
          tPos++;
        }
        nextStart = tryConsumeTitleToLineEnd(rawParagraph, tPos);
      }

      if (nextStart == null) break;

      refDefinitions.putIfAbsent(
        normLabel,
        () => (destination: dest!, lineNumber: paragraphLineOffsets[p]),
      );
      _verifyMarkdownLinkDestination(
        repoRoot: repoRoot,
        docName: docName,
        lineNumber: destLine,
        rawDestination: dest,
        errors: errors,
      );
      defStart = nextStart;
    }

    if (defStart >= rawParagraph.length) {
      rawParagraphBuffer.clear();
      rawParagraphLineOffsets.clear();
      currentProseQuoteDepth = null;
      return;
    }
    if (defStart > 0) {
      rawParagraph = rawParagraph.substring(defStart);
      paragraphLineOffsets = paragraphLineOffsets.sublist(defStart);
    }

    final proseOnlyBuffer = StringBuffer();
    final proseOnlyLineOffsets = <int>[];

    // CommonMark §2.4 & §6.1: process backslash escapes and multi-line inline code spans
    // across the full paragraph before scanning `[label](dest)` / `![alt](dest)` links.
    int pos = 0;
    while (pos < rawParagraph.length) {
      final lineNum = paragraphLineOffsets[pos];
      if (rawParagraph[pos] == r'\' && pos + 1 < rawParagraph.length) {
        proseOnlyBuffer.write(rawParagraph.substring(pos, pos + 2));
        proseOnlyLineOffsets.add(lineNum);
        proseOnlyLineOffsets.add(paragraphLineOffsets[pos + 1]);
        pos += 2;
        continue;
      }
      if (rawParagraph[pos] != '`') {
        proseOnlyBuffer.write(rawParagraph[pos]);
        proseOnlyLineOffsets.add(lineNum);
        pos++;
        continue;
      }

      int tickLen = 1;
      while (pos + tickLen < rawParagraph.length &&
          rawParagraph[pos + tickLen] == '`') {
        tickLen++;
      }
      final closeTick = _findExactBacktickRun(
        rawParagraph,
        pos + tickLen,
        tickLen,
      );
      if (closeTick == -1) {
        for (int k = 0; k < tickLen; k++) {
          proseOnlyBuffer.write('`');
          proseOnlyLineOffsets.add(paragraphLineOffsets[pos + k]);
        }
        pos += tickLen;
        continue;
      }

      final spanStart = pos + tickLen;
      final codeSpan = rawParagraph.substring(spanStart, closeTick);
      for (final extracted in _extractRepoPathTokensWithOffsets(codeSpan)) {
        final tokenLine = paragraphLineOffsets[spanStart + extracted.offset];
        _verifyCandidateRepoPath(
          repoRoot: repoRoot,
          docName: docName,
          lineNumber: tokenLine,
          rawToken: extracted.token,
          errors: errors,
        );
      }
      proseOnlyBuffer.write(' ');
      proseOnlyLineOffsets.add(lineNum);
      pos = closeTick + tickLen;
    }

    _scanMarkdownLinksInProseBlock(
      repoRoot: repoRoot,
      docName: docName,
      prose: proseOnlyBuffer.toString(),
      offsetLineNumbers: proseOnlyLineOffsets,
      refDefinitions: refDefinitions,
      unresolvedRefs: referencedKeys,
      errors: errors,
    );
    rawParagraphBuffer.clear();
    rawParagraphLineOffsets.clear();
    currentProseQuoteDepth = null;
  }

  for (int idx = 0; idx < lines.length; idx++) {
    final lineNumber = idx + 1;
    final line = lines[idx];

    final quotePrefixMatch = RegExp(r'^\s*(?:>\s*)*').firstMatch(line)!;
    final quotePrefix = quotePrefixMatch.group(0)!;
    final quoteDepth = '>'.allMatches(quotePrefix).length;
    final unquotedLine = quoteDepth > 0
        ? line.substring(quotePrefix.length)
        : line;

    // CommonMark §5.1: exiting a blockquote container automatically closes any unclosed
    // fenced code block that was opened inside that deeper blockquote.
    if (activeFenceMarker != null && quoteDepth < activeFenceQuoteDepth) {
      activeFenceMarker = null;
      activeFenceQuoteDepth = 0;
    }

    if (activeFenceMarker == null) {
      // CommonMark §4.5 + list/blockquote containers: backtick fences cannot contain
      // backticks in their info string (otherwise ` ```code``` ` is a single-line inline code span).
      final backtickFence = RegExp(r'^\s*(`{3,})([^`]*)$')
          .firstMatch(unquotedLine);
      final tildeFence = RegExp(r'^\s*(~{3,})(.*)$').firstMatch(unquotedLine);
      final openMarker = backtickFence?.group(1) ?? tildeFence?.group(1);
      if (openMarker != null) {
        flushProseParagraph();
        activeFenceMarker = openMarker;
        activeFenceQuoteDepth = quoteDepth;
        continue;
      }
    } else {
      final fenceChar = activeFenceMarker[0];
      if (quoteDepth == activeFenceQuoteDepth &&
          RegExp(
            '^\\s*${RegExp.escape(fenceChar)}{${activeFenceMarker.length},}\\s*\$',
          ).hasMatch(unquotedLine)) {
        activeFenceMarker = null;
        activeFenceQuoteDepth = 0;
        continue;
      }
      for (final token in _extractRepoPathTokens(unquotedLine)) {
        _verifyCandidateRepoPath(
          repoRoot: repoRoot,
          docName: docName,
          lineNumber: lineNumber,
          rawToken: token,
          errors: errors,
        );
      }
      continue;
    }

    if (unquotedLine.trim().isEmpty) {
      flushProseParagraph();
      continue;
    }

    if (currentProseQuoteDepth != null &&
        currentProseQuoteDepth != quoteDepth) {
      flushProseParagraph();
    }

    final isThematicBreak = RegExp(r'^ {0,3}(?:[-*_]\s*){3,}$')
        .hasMatch(unquotedLine);
    if (isThematicBreak) {
      flushProseParagraph();
      continue;
    }

    final isAtxHeading = RegExp(r'^ {0,3}#{1,6}(?:\s|$)')
        .hasMatch(unquotedLine);
    final isNewListItem = RegExp(r'^\s*(?:[-*+]|\d+[.)])\s+')
        .hasMatch(unquotedLine);
    final isTableRow = unquotedLine.trimLeft().startsWith('|');
    if (isAtxHeading || isNewListItem || isTableRow) {
      flushProseParagraph();
    }

    currentProseQuoteDepth = quoteDepth;
    if (rawParagraphLineOffsets.isNotEmpty) {
      rawParagraphBuffer.write('\n');
      rawParagraphLineOffsets.add(lineNumber);
    }
    rawParagraphBuffer.write(unquotedLine);
    for (int k = 0; k < unquotedLine.length; k++) {
      rawParagraphLineOffsets.add(lineNumber);
    }
    if (isAtxHeading || isTableRow) {
      flushProseParagraph();
    }
  }

  flushProseParagraph();

  for (final ref in referencedKeys) {
    if (!refDefinitions.containsKey(ref.refKey)) {
      errors.add(
        '$docName:${ref.lineNumber} undefined Markdown link reference "[${ref.refKey}]"',
      );
    }
  }

  final indexed = <(int line, int order, String msg)>[];
  final prefixLen = docName.length + 1;
  for (int idx = 0; idx < errors.length; idx++) {
    final msg = errors[idx];
    int parsedLine = 0;
    if (msg.startsWith('$docName:')) {
      final spaceIdx = msg.indexOf(' ', prefixLen);
      if (spaceIdx != -1) {
        parsedLine = int.tryParse(msg.substring(prefixLen, spaceIdx)) ?? 0;
      }
    }
    indexed.add((parsedLine, idx, msg));
  }
  indexed.sort((a, b) {
    final cmp = a.$1.compareTo(b.$1);
    return cmp != 0 ? cmp : a.$2.compareTo(b.$2);
  });
  return indexed.map((e) => e.$3).toList();
}

void main() {
  group('Build, FRB Codegen, SDK/Import Rules & CI/CD Hygiene', () {
    test('Hermetic rust/s3nomi_inspection/build.rs, DT_SONAME-only rust/build.rs, tool/generate_frb.sh, opaque GatewayListSource, WASM exports, and dart_test.yaml satisfy repo contracts', () async {
      final rustBuildRsFile = File('rust/build.rs');
      expect(
        rustBuildRsFile.existsSync(),
        isTrue,
        reason: 'rust/build.rs must emit ELF DT_SONAME for librust_lib_s3nomi_app.so on Linux (39.2)',
      );
      final rustBuildRs = rustBuildRsFile.readAsStringSync();
      expect(
        rustBuildRs.split('\n').length,
        lessThanOrEqualTo(25),
        reason:
            'rust/build.rs must remain a minimal <=25-line DT_SONAME emitter',
      );
      expect(rustBuildRs, contains('-Wl,-soname,librust_lib_s3nomi_app.so'));
      expect(rustBuildRs, isNot(contains('frb_generated.rs')));
      expect(rustBuildRs, isNot(contains('std::fs')));
      expect(rustBuildRs, isNot(contains('fs::write')));
      expect(rustBuildRs, isNot(contains('File::create')));
      expect(rustBuildRs, isNot(contains('OpenOptions')));
      final inspectionBuildRs = File('rust/s3nomi_inspection/build.rs')
          .readAsStringSync();
      expect(inspectionBuildRs, isNot(contains('frb_generated.rs')));
      expect(inspectionBuildRs, contains('fallback_dir.join("inspection")'));
      expect(inspectionBuildRs, isNot(contains('../../../s3nomi')));
      expect(inspectionBuildRs, isNot(contains('S3NOMI_DIR')));

      final genScript = File('tool/generate_frb.sh');
      expect(genScript.existsSync(), isTrue);
      final genScriptRaw = genScript.readAsStringSync();
      expect(genScriptRaw, contains('flutter_rust_bridge_codegen generate'));
      expect(genScriptRaw, isNot(contains('zeroize_types')));
      expect(
        genScriptRaw,
        isNot(contains('src.replace(default_handler, custom_handler)')),
      );
      expect(genScriptRaw, isNot(contains("export 'client/diagnostics.dart'")));
      expect(genScriptRaw, contains('std::mem::take(&mut self.'));

      final transfersDartRaw = File('lib/src/rust/api/client/transfers.dart')
          .readAsStringSync();
      expect(
        transfersDartRaw,
        contains(
          'abstract class GatewayListSource implements RustOpaqueInterface',
        ),
      );
      expect(transfersDartRaw, isNot(contains('final String secretKey')));
      expect(transfersDartRaw, isNot(contains('get secretKey')));
      expect(transfersDartRaw, isNot(contains('secretKey(')));

      final selfTestRes = await Process.run('./tool/generate_frb.sh', const [
        '--self-test',
      ]);
      expect(
        selfTestRes.exitCode,
        equals(0),
        reason:
            'generate_frb.sh --self-test failed:\n${selfTestRes.stdout}\n${selfTestRes.stderr}',
      );

      final webFrbRaw = File('lib/src/rust/frb_generated.web.dart')
          .readAsStringSync();
      final webPkgJsRaw = File('web/pkg/rust_lib_s3nomi_app.js')
          .readAsStringSync();
      final arcSymbols = RegExp(
        r'\brust_arc_(?:increment|decrement)_strong_count_RustOpaque_[A-Za-z0-9_]+\b',
      ).allMatches(webFrbRaw).map((m) => m.group(0)!).toSet();
      expect(arcSymbols, isNotEmpty);
      for (final sym in arcSymbols) {
        expect(
          webPkgJsRaw,
          contains(sym),
          reason:
              'Tracked web/pkg/rust_lib_s3nomi_app.js is missing WASM export $sym (re-run ./tool/build_web_wasm.sh)',
        );
      }

      final cargoTomlRaw = File('rust/Cargo.toml').readAsStringSync();
      expect(cargoTomlRaw, contains('[profile.dev-ffi]'));
      expect(cargoTomlRaw, contains('inherits = "dev"'));
      expect(cargoTomlRaw, contains('lto = false'));
      expect(cargoTomlRaw, contains('default-members = ["."]'));
      expect(
        cargoTomlRaw,
        contains('crate-type = ["cdylib", "staticlib", "rlib"]'),
      );
      expect(cargoTomlRaw, contains('default = ["frb-ffi"]'));
      expect(cargoTomlRaw, contains('frb-ffi = ["dep:flutter_rust_bridge"]'));
      expect(
        RegExp(r'^\s*clap\s*=', multiLine: true).hasMatch(cargoTomlRaw),
        isFalse,
        reason: 'clap must stay strictly inside rust/s3nomi_cli/Cargo.toml (never in root rust/Cargo.toml)',
      );

      final cliCargoTomlRaw = File('rust/s3nomi_cli/Cargo.toml')
          .readAsStringSync();
      expect(cliCargoTomlRaw, contains('[[bin]]'));
      expect(cliCargoTomlRaw, contains('name = "s3nomi-cli"'));
      expect(
        RegExp(r'rust_lib_s3nomi_app\s*=\s*\{[^}]*default-features\s*=\s*false')
            .hasMatch(cliCargoTomlRaw),
        isTrue,
        reason: 'rust/s3nomi_cli/Cargo.toml must depend on rust_lib_s3nomi_app with default-features = false',
      );
      expect(
        RegExp(r'^\s*clap\s*=', multiLine: true).hasMatch(cliCargoTomlRaw),
        isTrue,
      );

      final dartTestDoc =
          loadYaml(File('dart_test.yaml').readAsStringSync()) as YamlMap;
      final declaredTags = dartTestDoc['tags'] as YamlMap;
      expect(declaredTags.containsKey('live-daemon'), isTrue);
      expect(declaredTags.containsKey('build-smoke'), isTrue);
      expect(declaredTags.containsKey('process-signal'), isTrue);
      final presets = dartTestDoc['presets'] as YamlMap;
      expect((presets['live-daemon'] as YamlMap)['concurrency'], equals(1));
    });

    test(
      'Standalone cargo check --lib compiles hermetically without ../../s3nomi or S3NOMI_ALLOW_FALLBACK_VAULT and never mutates frb_generated.rs',
      tags: const ['build-smoke'],
      () async {
        final isolatedTarget = Directory.systemTemp.createTempSync(
          's3nomi_hermetic_build_',
        );
        addTearDown(() {
          if (isolatedTarget.existsSync()) {
            isolatedTarget.deleteSync(recursive: true);
          }
        });

        final env = Map<String, String>.from(Platform.environment)
          ..['S3NOMI_DIR'] = '${isolatedTarget.path}/missing_s3nomi_repo'
          ..remove('S3NOMI_ALLOW_FALLBACK_VAULT');

        final frbBefore = File('rust/src/frb_generated.rs').readAsStringSync();
        final res = await Process.run(
          'cargo',
          [
            'check',
            '--lib',
            '--locked',
            '--target-dir',
            '${isolatedTarget.path}/target',
          ],
          workingDirectory: '${Directory.current.path}/rust',
          environment: env,
        );
        expect(
          res.exitCode,
          equals(0),
          reason:
              'Hermetic standalone cargo check failed:\n${res.stdout}\n${res.stderr}',
        );
        final frbAfter = File('rust/src/frb_generated.rs').readAsStringSync();
        expect(
          frbAfter,
          equals(frbBefore),
          reason:
              'cargo check must never mutate tracked rust/src/frb_generated.rs',
        );
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );

    test('pubspec.yaml targets stable SDK, pins collection/material_ui/cupertino_ui, analysis_options.yaml avoids blanket deprecation suppression, and decoupled UI imports are enforced everywhere', () {
      final pubspecDoc =
          loadYaml(File('pubspec.yaml').readAsStringSync()) as YamlMap;
      final description = (pubspecDoc['description'] as String?) ?? '';
      expect(description, isNotEmpty);
      expect(description, isNot(equals('A new Flutter project.')));
      expect(description.toLowerCase(), contains('s3nomi'));

      final env = pubspecDoc['environment'] as YamlMap;
      final sdkConstraint = env['sdk'] as String;
      expect(sdkConstraint, isNot(contains('beta')));
      expect(sdkConstraint, isNot(contains('dev')));
      expect(sdkConstraint, isNot(contains('alpha')));
      expect(env['flutter'], isNotNull);

      final deps = pubspecDoc['dependencies'] as YamlMap;
      for (final entry in deps.entries) {
        final name = '${entry.key}';
        final val = entry.value;
        if (val is String) {
          expect(
            val.trim(),
            isNot(equals('any')),
            reason:
                'Dependency "$name" in pubspec.yaml must not use unpinned "any"',
          );
        }
      }
      expect('${deps['collection']}', startsWith('^'));
      expect('${deps['material_ui']}', startsWith('^'));
      expect('${deps['cupertino_ui']}', startsWith('^'));

      final analysisRaw = File('analysis_options.yaml').readAsStringSync();
      expect(
        analysisRaw,
        isNot(contains('deprecated_member_use')),
        reason: 'analysis_options.yaml must not suppress deprecated_member_use globally',
      );

      final forbiddenMaterialDirective = RegExp(
        r'''^\s*(?:import|export)\s+['"]package:flutter/material\.dart['"]''',
        multiLine: true,
      );
      final forbiddenCupertinoDirective = RegExp(
        r'''^\s*(?:import|export)\s+['"]package:flutter/cupertino\.dart['"]''',
        multiLine: true,
      );
      for (final dirName in [
        'lib',
        'test',
        'integration_test',
        'test_driver',
      ]) {
        for (final entity in Directory(dirName).listSync(recursive: true)) {
          if (entity is! File || !entity.path.endsWith('.dart')) continue;
          if (entity.path.contains('lib/src/rust/') ||
              entity.path.contains('lib/src/l10n/app_localizations')) {
            continue;
          }
          final content = entity.readAsStringSync();
          expect(
            forbiddenMaterialDirective.hasMatch(content),
            isFalse,
            reason:
                '${entity.path} must import package:material_ui/material_ui.dart',
          );
          expect(
            forbiddenCupertinoDirective.hasMatch(content),
            isFalse,
            reason:
                '${entity.path} must import package:cupertino_ui/cupertino_ui.dart',
          );
        }
      }
    });

    test('GitHub Actions CI workflow (.github/workflows/ci.yml) and tool/dev.sh enforce Rust, WASM, Dart, caching, freshness gates, and all 6 release targets', () async {
      final ciFile = File('.github/workflows/ci.yml');
      expect(ciFile.existsSync(), isTrue);
      final raw = ciFile.readAsStringSync();
      final ciDoc = loadYaml(raw) as YamlMap;

      expect(ciDoc['permissions'], isA<YamlMap>());
      expect((ciDoc['permissions'] as YamlMap)['contents'], equals('read'));

      final jobs = ciDoc['jobs'] as YamlMap;
      expect(jobs.containsKey('rust-checks'), isTrue);
      expect(jobs.containsKey('wasm-verification'), isTrue);
      expect(jobs.containsKey('dart-analyze-and-test'), isTrue);
      expect(jobs.containsKey('release-smoke-builds'), isTrue);

      expect(
        raw,
        isNot(contains('actions/checkout@v4')),
        reason: 'actions/checkout@v4 initializes SHA-1 repos and fails on object-format=sha256 GitHub repositories',
      );
      for (final jobName in const <String>[
        'rust-checks',
        'wasm-verification',
        'dart-analyze-and-test',
        'android-jvm-unit-tests',
        'web-browser-e2e',
        'linux-signed-loader-smoke',
        'release-smoke-builds',
        'apple-smoke-matrix',
        'publish-github-release',
      ]) {
        final jobSteps = ((jobs[jobName] as YamlMap)['steps'] as YamlList)
            .cast<YamlMap>();
        expect(
          jobSteps.any((s) => s['uses'] == 'actions/checkout@v7'),
          isTrue,
          reason:
              '$jobName must check out the repository using actions/checkout@v7 for SHA-256 Git object-format support',
        );
      }

      expect(raw, contains('cargo test'));
      expect(raw, contains('cargo clippy'));
      expect(raw, contains('cargo audit'));
      expect(raw, contains('./tool/build_web_wasm.sh'));
      expect(raw, contains('./tool/generate_frb.sh'));
      expect(raw, contains('flutter analyze'));
      expect(raw, contains('flutter test'));

      expect(raw, contains('flutter build apk --release'));
      expect(raw, contains('flutter build linux --release'));
      expect(raw, contains('flutter build windows --release'));
      expect(raw, contains('flutter build macos --release'));
      expect(raw, contains('flutter build ios --release --no-codesign'));
      expect(raw, contains('flutter build web --release'));

      expect(raw, contains('taiki-e/install-action@v2'));
      expect(raw, isNot(contains('cargo install --locked cargo-audit')));
      expect(raw, isNot(contains('cargo install --locked wasm-pack')));
      expect(raw, contains('git diff --exit-code lib/src/l10n/'));
      expect(
        raw,
        contains(
          'git diff --exit-code web/pkg/package.json web/pkg-oob/package.json',
        ),
      );
      expect(raw, contains('./tool/build_oob_wasm.sh'));
      expect(raw, contains('./tool/dev.sh verify-web-pkg'));
      expect(raw, contains('SOURCE_DATE_EPOCH'));
      expect(raw, contains('--remap-path-prefix'));
      final referencedSecrets = RegExp(r'secrets\.([A-Za-z0-9_]+)')
          .allMatches(raw)
          .map((m) => m.group(1)!)
          .toSet();
      const allowedAndroidSigningSecrets = <String>{
        'ANDROID_KEYSTORE_BASE64',
        'ANDROID_KEY_ALIAS',
        'ANDROID_KEYSTORE_PASSWORD',
        'ANDROID_KEY_PASSWORD',
      };
      expect(
        referencedSecrets.difference(allowedAndroidSigningSecrets),
        isEmpty,
        reason:
            'ci.yml may reference only optional Android release keystore secrets, found: $referencedSecrets',
      );
      expect(raw, isNot(contains('RELEASE_SIGNING')));
      expect(raw, isNot(contains('ML_DSA_65_SK')));

      final wasmSteps =
          ((jobs['wasm-verification'] as YamlMap)['steps'] as YamlList)
              .cast<YamlMap>();
      final wasmCacheStep = wasmSteps.firstWhere(
        (s) => s['uses'] == 'Swatinem/rust-cache@v2',
        orElse: () => YamlMap(),
      );
      expect(
        wasmCacheStep.isNotEmpty,
        isTrue,
        reason: 'wasm-verification must cache Cargo artifacts via Swatinem/rust-cache@v2',
      );
      final wasmCacheWith = wasmCacheStep['with'] as YamlMap?;
      expect(
        '${wasmCacheWith?['key'] ?? ''}',
        contains('nightly_hash'),
        reason: 'wasm-verification Swatinem/rust-cache@v2 must key on rustc +nightly -vV',
      );
      expect(
        wasmSteps.any((s) => s['uses'] == 'actions/cache@v6'),
        isTrue,
        reason:
            'wasm-verification must cache flutter_rust_bridge_codegen binary',
      );
      expect(
        wasmSteps.any((s) => s['uses'] == 'actions/upload-artifact@v7'),
        isTrue,
        reason: 'wasm-verification must upload verified web/pkg artifact',
      );

      final dartSteps =
          ((jobs['dart-analyze-and-test'] as YamlMap)['steps'] as YamlList)
              .cast<YamlMap>();
      final dartTestStep = dartSteps.firstWhere(
        (s) => '${s['run'] ?? ''}'.contains('flutter test'),
      );
      final dartTestEnv = dartTestStep['env'] as YamlMap?;
      expect('${dartTestEnv?['S3NOMI_SKIP_CARGO_BUILD']}', equals('1'));
      expect(
        '${dartTestEnv?['S3NOMI_TEST_FFI_LIB_PATH'] ?? ''}',
        contains('rust/target/dev-ffi/librust_lib_s3nomi_app.so'),
      );

      final androidJvmJob = jobs['android-jvm-unit-tests'] as YamlMap;
      expect(
        '${androidJvmJob['if'] ?? ''}',
        isNot(contains('refs/tags/v')),
        reason: 'Android Kotlin JVM unit tests must run on every push and PR',
      );
      final androidJvmSteps = (androidJvmJob['steps'] as YamlList)
          .cast<YamlMap>();
      expect(
        androidJvmSteps.any((s) {
          final withMap = s['with'] as YamlMap?;
          return s['uses'] == 'actions/setup-java@v6' &&
              '${withMap?['java-version']}' == '21' &&
              '${withMap?['cache']}' == 'gradle';
        }),
        isTrue,
        reason:
            'android-jvm-unit-tests must configure Java 21 with Gradle cache',
      );
      expect(
        androidJvmSteps.any(
          (s) => '${s['run'] ?? ''}'.contains('./gradlew testDebugUnitTest'),
        ),
        isTrue,
        reason:
            'android-jvm-unit-tests must execute ./gradlew testDebugUnitTest',
      );

      final webE2eJob = jobs['web-browser-e2e'] as YamlMap;
      expect(
        '${webE2eJob['if'] ?? ''}',
        isNot(contains('refs/tags/v')),
        reason: 'Headless browser WASM E2E must run on every push and PR',
      );
      expect(
        (webE2eJob['needs'] as YamlList).cast<String>(),
        contains('wasm-verification'),
      );
      final webE2eSteps = (webE2eJob['steps'] as YamlList).cast<YamlMap>();
      expect(
        webE2eSteps.any(
          (s) => '${s['run'] ?? ''}'.contains('./tool/dev.sh web-e2e'),
        ),
        isTrue,
        reason: 'web-browser-e2e must run ./tool/dev.sh web-e2e',
      );

      final linuxSignedJob = jobs['linux-signed-loader-smoke'] as YamlMap;
      expect(
        '${linuxSignedJob['if'] ?? ''}',
        isNot(contains('refs/tags/v')),
        reason: 'Linux signed-loader and AppImage smoke must run on every push and PR',
      );
      expect(
        (linuxSignedJob['needs'] as YamlList).cast<String>(),
        contains('rust-checks'),
      );
      final linuxSignedRun = (linuxSignedJob['steps'] as YamlList)
          .cast<YamlMap>()
          .map((s) => '${s['run'] ?? ''}')
          .join('\n');
      for (final requiredToken in const <String>[
        'S3NOMI_OFFICIAL_SIGNED_RELEASE=1 flutter build linux --debug',
        'sign-release --keygen',
        'sign-ffi-lib',
        'S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON',
        '--s3nomi-self-test',
        'soname_noload=ok',
        'tool/package_linux_appimage.py',
        '--require-ffi-sig',
      ]) {
        expect(
          linuxSignedRun,
          contains(requiredToken),
          reason:
              'linux-signed-loader-smoke must verify $requiredToken on every push and PR',
        );
      }

      final smokeJob = jobs['release-smoke-builds'] as YamlMap;
      final smokeNeeds = (smokeJob['needs'] as YamlList).cast<String>();
      expect(
        smokeNeeds,
        containsAll(<String>[
          'rust-checks',
          'wasm-verification',
          'dart-analyze-and-test',
        ]),
      );
      final smokeMatrixTargets =
          (((smokeJob['strategy'] as YamlMap)['matrix'] as YamlMap)['include']
                  as YamlList)
              .cast<YamlMap>()
              .map((entry) => '${entry['target']}')
              .toList();
      expect(
        smokeMatrixTargets,
        unorderedEquals(const <String>['apk', 'linux', 'windows', 'web']),
        reason: 'release-smoke-builds must require core apk/linux/windows/web legs fail-closed',
      );
      final smokeSteps = (smokeJob['steps'] as YamlList).cast<YamlMap>();
      final smokeCacheStep = smokeSteps.firstWhere(
        (s) => s['uses'] == 'Swatinem/rust-cache@v2',
        orElse: () => YamlMap(),
      );
      expect(smokeCacheStep.isNotEmpty, isTrue);
      expect(
        '${(smokeCacheStep['with'] as YamlMap?)?['key'] ?? ''}',
        contains('matrix.target'),
        reason: 'release-smoke-builds Swatinem/rust-cache@v2 must key on matrix.target',
      );
      expect(
        smokeSteps.any((s) => s['uses'] == 'actions/download-artifact@v8'),
        isTrue,
        reason: 'release-smoke-builds (web) must download verified web-wasm-pkg artifact',
      );
      final smokeCombinedRun = smokeSteps
          .map((s) => '${s['run'] ?? ''}')
          .join('\n');
      expect(
        smokeCombinedRun,
        contains('export S3NOMI_OFFICIAL_SIGNED_RELEASE=1'),
      );
      expect(smokeCombinedRun, contains('sign-ffi-lib'));
      expect(smokeCombinedRun, contains('--require-ffi-sig'));

      final appleMatrixJob = jobs['apple-smoke-matrix'] as YamlMap;
      final appleMatrixTargets =
          (((appleMatrixJob['strategy'] as YamlMap)['matrix']
                      as YamlMap)['include']
                  as YamlList)
              .cast<YamlMap>()
              .map((entry) => '${entry['target']}')
              .toList();
      expect(
        appleMatrixTargets,
        unorderedEquals(const <String>['macos', 'ios']),
        reason:
            'apple-smoke-matrix must isolate macos and ios Apple smoke legs',
      );
      final appleMatrixSteps = (appleMatrixJob['steps'] as YamlList)
          .cast<YamlMap>();
      expect(
        '${appleMatrixSteps.first['run'] ?? ''}',
        contains('apple-started-'),
        reason: 'apple-smoke-matrix must record allocation markers in step 1',
      );
      expect(
        appleMatrixSteps.any(
          (s) =>
              s['uses'] == 'actions/upload-artifact@v7' &&
              '${(s['with'] as YamlMap?)?['name'] ?? ''}'.contains(
                'apple-passed-',
              ),
        ),
        isTrue,
        reason: 'apple-smoke-matrix must upload completion markers after all checks',
      );

      final appleGateJob = jobs['apple-smoke-builds'] as YamlMap;
      expect(
        (appleGateJob['needs'] as YamlList).cast<String>(),
        equals(const <String>['apple-smoke-matrix']),
      );
      final appleGateOutputs = appleGateJob['outputs'] as YamlMap;
      for (final key in const <String>[
        'runner_started',
        'macos_started',
        'macos_passed',
        'ios_started',
        'ios_passed',
        'matrix_result',
      ]) {
        expect(
          appleGateOutputs.containsKey(key),
          isTrue,
          reason: 'apple-smoke-builds must export $key',
        );
      }
      final appleGateRun = (appleGateJob['steps'] as YamlList)
          .cast<YamlMap>()
          .map((s) => '${s['run'] ?? ''}')
          .join('\n');
      expect(appleGateRun, contains('if matrix_result != "success":'));
      expect(appleGateRun, contains('/actions/runs/'));
      expect(appleGateRun, contains('if not isinstance(payload, dict):'));
      expect(
        appleGateRun,
        contains(
          'if not isinstance(jobs, list) or not isinstance(total_count, int) or isinstance(total_count, bool) or total_count > len(jobs):',
        ),
      );
      expect(appleGateRun, contains('len(matched) != 1'));
      expect(appleGateRun, contains('if not isinstance(raw_steps, list):'));
      expect(
        appleGateRun,
        contains('if not steps and conclusion != "failure":'),
      );
      expect(
        appleGateRun,
        contains(
          'macos_passed = bool(macos_passed and steps and conclusion == "success")',
        ),
      );
      expect(
        appleGateRun,
        contains(
          'ios_passed = bool(ios_passed and steps and conclusion == "success")',
        ),
      );
      expect(appleGateRun, contains('exit 1'));

      final publishJob = jobs['publish-github-release'] as YamlMap;
      expect(
        (publishJob['needs'] as YamlList).cast<String>(),
        unorderedEquals(const <String>[
          'release-smoke-builds',
          'apple-smoke-builds',
        ]),
      );
      final publishIf = '${publishJob['if'] ?? ''}';
      expect(publishIf, contains('always()'));
      expect(publishIf, contains("startsWith(github.ref, 'refs/tags/v')"));
      expect(
        publishIf,
        contains("needs.release-smoke-builds.result == 'success'"),
      );
      final publishRun = (publishJob['steps'] as YamlList)
          .cast<YamlMap>()
          .map((s) => '${s['run'] ?? ''}')
          .join('\n');
      for (final requiredPublishToken in const <String>[
        's3nomi-app-\${VER}-linux-x86_64.AppImage',
        's3nomi-app-\${VER}-windows-x86_64.exe',
        's3nomi-app-\${VER}-android-universal.apk',
        's3nomi-cli-\${VER}-linux-x86_64.tar.gz',
        's3nomi-cli-\${VER}-windows-x86_64.zip',
        's3nomi-app-\${VER}-macos-universal.dmg',
        's3nomi-cli-\${VER}-macos-universal.tar.gz',
        'self-verify --offline',
        'APPLE_RUNNER_STARTED MACOS_STARTED MACOS_PASSED IOS_STARTED IOS_PASSED',
        '"\${apple_flag_val}" != "true" && "\${apple_flag_val}" != "false"',
        '"\${MACOS_STARTED}" == "false"',
        '"\${IOS_STARTED}" == "false"',
        '::warning::',
        'exit 1',
      ]) {
        expect(
          publishRun,
          contains(requiredPublishToken),
          reason:
              'publish-github-release must enforce $requiredPublishToken in release gating',
        );
      }

      expect(raw, contains('./tool/dev.sh linux-smoke'));
      expect(raw, contains('./gradlew testDebugUnitTest'));
      expect(
        raw,
        contains('xcodebuild test -workspace macos/Runner.xcworkspace'),
      );
      expect(
        raw,
        contains('xcodebuild test -workspace ios/Runner.xcworkspace'),
      );
      expect(raw, contains('s3nomi_app.exe --s3nomi-self-test'));
      expect(
        raw,
        contains('flutter build web --release --no-web-resources-cdn'),
      );
      expect(raw, contains('test -f build/web/coi_bootstrap.js'));
      expect(raw, contains('./tool/dev.sh web-manifest --dir build/web'));
      expect(
        raw,
        contains('./tool/dev.sh web-manifest --dir build/web --check'),
      );
      expect(
        raw,
        contains('node test/web/browser_e2e_harness.mjs --root=build/web'),
      );
      expect(raw, contains('cargo check --lib --no-default-features --locked'));
      expect(raw, contains('cargo test --locked -p s3nomi_cli'));
      expect(
        raw,
        contains(
          'cargo build --release --locked --manifest-path rust/Cargo.toml -p s3nomi_cli',
        ),
      );
      expect(raw, contains('s3nomi-cli'));
      expect(raw, contains('--version'));
      expect(raw, contains('doctor --offline'));
      expect(raw, contains('S3NOMI_SHA256_CLI'));

      final cliSmokeStep = smokeSteps.firstWhere(
        (s) => '${s['run'] ?? ''}'.contains(
          'cargo build --release --locked --manifest-path rust/Cargo.toml -p s3nomi_cli',
        ),
        orElse: () => YamlMap(),
      );
      expect(
        cliSmokeStep.isNotEmpty,
        isTrue,
        reason:
            'release-smoke-builds must build & smoke-verify release s3nomi-cli',
      );
      final cliSmokeIf = '${cliSmokeStep['if'] ?? ''}';
      for (final desktopTarget in const <String>['linux', 'windows']) {
        expect(
          cliSmokeIf,
          contains(desktopTarget),
          reason:
              's3nomi-cli release smoke step must target $desktopTarget in CI',
        );
      }
      final macCliSmokeStep = appleMatrixSteps.firstWhere(
        (s) => '${s['run'] ?? ''}'.contains(
          'cargo build --release --locked --manifest-path rust/Cargo.toml -p s3nomi_cli',
        ),
        orElse: () => YamlMap(),
      );
      expect(
        macCliSmokeStep.isNotEmpty &&
            '${macCliSmokeStep['if'] ?? ''}'.contains('macos'),
        isTrue,
        reason: 's3nomi-cli release smoke step must target macos in apple-smoke-matrix',
      );

      final windowsSecuritySteps = smokeSteps.where((s) {
        final run = '${s['run'] ?? ''}';
        final cond = '${s['if'] ?? ''}'.toLowerCase();
        return run.contains('cargo test') &&
            (cond.isEmpty || cond.contains('windows'));
      }).toList();
      final windowsCombinedRun = windowsSecuritySteps
          .map((s) => '${s['run'] ?? ''}')
          .join('\n');
      final macSecuritySteps = appleMatrixSteps.where((s) {
        final run = '${s['run'] ?? ''}';
        final cond = '${s['if'] ?? ''}'.toLowerCase();
        return run.contains('cargo test') &&
            (cond.isEmpty || cond.contains('macos'));
      }).toList();
      final macCombinedRun = macSecuritySteps
          .map((s) => '${s['run'] ?? ''}')
          .join('\n');
      for (final suite in const <String>[
        'fs_security',
        'mlock_secret',
        's3nomi_loader_verify',
      ]) {
        expect(
          windowsCombinedRun,
          contains(suite),
          reason:
              'release-smoke-builds must run Rust $suite security tests on windows',
        );
        expect(
          macCombinedRun,
          contains(suite),
          reason:
              'apple-smoke-matrix must run Rust $suite security tests on macos',
        );
      }

      final devScript = File('tool/dev.sh');
      expect(devScript.existsSync(), isTrue);
      final devScriptRaw = devScript.readAsStringSync();
      expect(devScriptRaw, contains('cargo test --locked -p s3nomi_cli'));
      expect(
        devScriptRaw,
        contains('"cargo", "test", "--locked", "-p", "s3nomi_cli"'),
      );
      expect(
        devScriptRaw,
        contains('cargo check --no-default-features --lib --locked'),
      );
      expect(
        devScriptRaw,
        contains('cargo clippy -p s3nomi_cli --all-targets --locked'),
      );
      expect(
        devScriptRaw,
        contains('from __future__ import annotations'),
        reason: 'tool/dev.sh Python helper must support macOS Python 3.9+',
      );
      expect(devScriptRaw, contains('scan_rust_ignored_tests'));
      expect(devScriptRaw, contains('scan_dart_skips'));
      expect(devScriptRaw, contains('_is_allowed_dart_skip_expr'));
      expect(devScriptRaw, contains('resolve_rust_test_floor'));
      expect(devScriptRaw, contains('S3NOMI_APP_MIN_RUST_TESTS'));
      expect(devScriptRaw, contains('S3NOMI_APP_MIN_DART_TESTS'));

      if (!Platform.isWindows) {
        expect(
          devScript.statSync().mode & 0x49,
          isNonZero,
          reason: 'tool/dev.sh must have executable permission bits set',
        );

        final helpRes = await Process.run('./tool/dev.sh', const ['--help']);
        expect(helpRes.exitCode, equals(0));
        final helpOut = '${helpRes.stdout}';
        for (final subcmd in const <String>[
          'quick',
          'rust',
          'linux-smoke',
          'web-e2e',
          'live-daemon',
          'codegen',
          'wasm',
          'verify-web-pkg',
          'web-manifest',
          'fmt',
          'ci',
          '--self-test',
        ]) {
          expect(helpOut, contains(subcmd));
        }

        final failClosedLiveRes = await Process.run(
          './tool/dev.sh',
          const <String>['live-daemon'],
          environment: <String, String>{
            ...Platform.environment,
            'S3NOMI_DIR': '/nonexistent/s3nomi',
            'S3NOMI_BIN': '/nonexistent/s3nomi/bin/s3nomi',
            'ONBOARD_BIN': '/nonexistent/s3nomi/bin/onboard',
          },
        );
        expect(
          failClosedLiveRes.exitCode,
          isNot(equals(0)),
          reason: 'tool/dev.sh live-daemon must fail closed when binaries are missing',
        );

        final noArgRes = await Process.run('./tool/dev.sh', const <String>[]);
        expect(noArgRes.exitCode, equals(2));

        final badCmdRes = await Process.run('./tool/dev.sh', const <String>[
          'nonexistent-subcmd',
        ]);
        expect(badCmdRes.exitCode, equals(2));

        final devSelfTestRes = await Process.run(
          './tool/dev.sh',
          const <String>['--self-test'],
        );
        expect(
          devSelfTestRes.exitCode,
          equals(0),
          reason:
              'tool/dev.sh --self-test failed:\n${devSelfTestRes.stdout}\n${devSelfTestRes.stderr}',
        );

        final verifyWebRes = await Process.run('./tool/dev.sh', const <String>[
          'verify-web-pkg',
        ]);
        expect(
          verifyWebRes.exitCode,
          equals(0),
          reason:
              'tool/dev.sh verify-web-pkg failed:\n${verifyWebRes.stdout}\n${verifyWebRes.stderr}',
        );
      }
    });

    test('39.1 rust/s3nomi_cli/src and rust/s3nomi_frb_stub/src contain zero .unwrap( or .expect( in non-test production code', () {
      bool isWordChar(int c) =>
          (c >= 0x30 && c <= 0x39) ||
          (c >= 0x41 && c <= 0x5A) ||
          (c >= 0x61 && c <= 0x7A) ||
          c == 0x5F ||
          c == 0x24;

      String stripRustCommentsAndLiterals(String src) {
        final out = StringBuffer();
        final n = src.length;
        int i = 0;
        while (i < n) {
          final c = src.codeUnitAt(i);
          final next = i + 1 < n ? src.codeUnitAt(i + 1) : -1;

          if (c == 0x2F && next == 0x2F) {
            out.write(' ');
            i += 2;
            while (i < n && src.codeUnitAt(i) != 0x0A) {
              i++;
            }
            continue;
          }

          if (c == 0x2F && next == 0x2A) {
            out.write(' ');
            i += 2;
            int depth = 1;
            while (i < n && depth > 0) {
              final cur = src.codeUnitAt(i);
              final nxt = i + 1 < n ? src.codeUnitAt(i + 1) : -1;
              if (cur == 0x2F && nxt == 0x2A) {
                depth++;
                i += 2;
              } else if (cur == 0x2A && nxt == 0x2F) {
                depth--;
                i += 2;
              } else {
                if (cur == 0x0A) out.write('\n');
                i++;
              }
            }
            continue;
          }

          final prevIsWord = i > 0 && isWordChar(src.codeUnitAt(i - 1));
          if (!prevIsWord &&
              (c == 0x72 || ((c == 0x62 || c == 0x63) && next == 0x72))) {
            final rPos = c == 0x72 ? i : i + 1;
            int j = rPos + 1;
            int hashes = 0;
            while (j < n && src.codeUnitAt(j) == 0x23) {
              hashes++;
              j++;
            }
            if (j < n && src.codeUnitAt(j) == 0x22) {
              i = j + 1;
              out.write('""');
              while (i < n) {
                final ch = src.codeUnitAt(i);
                if (ch == 0x0A) out.write('\n');
                i++;
                if (ch == 0x22) {
                  int matched = 0;
                  while (matched < hashes &&
                      i + matched < n &&
                      src.codeUnitAt(i + matched) == 0x23) {
                    matched++;
                  }
                  if (matched == hashes) {
                    i += hashes;
                    break;
                  }
                }
              }
              continue;
            }
          }

          if (c == 0x27) {
            if (i + 2 < n &&
                next != 0x5C &&
                next != 0x27 &&
                next != 0x0A &&
                src.codeUnitAt(i + 2) == 0x27) {
              out.write("''");
              i += 3;
              continue;
            }
            if (next == 0x5C && i + 2 < n) {
              int j = i + 3;
              while (j < n &&
                  j <= i + 12 &&
                  src.codeUnitAt(j) != 0x27 &&
                  src.codeUnitAt(j) != 0x0A) {
                j++;
              }
              if (j < n && src.codeUnitAt(j) == 0x27) {
                out.write("''");
                i = j + 1;
                continue;
              }
            }
            out.writeCharCode(c);
            i++;
            continue;
          }

          if (c == 0x22) {
            out.write('""');
            i++;
            while (i < n) {
              final ch = src.codeUnitAt(i);
              if (ch == 0x0A) out.write('\n');
              i++;
              if (ch == 0x5C && i < n) {
                if (src.codeUnitAt(i) == 0x0A) out.write('\n');
                i++;
                continue;
              }
              if (ch == 0x22) break;
            }
            continue;
          }

          out.writeCharCode(c);
          i++;
        }
        return out.toString();
      }

      String stripCfgTestItems(String code) {
        final out = StringBuffer();
        final cfgTestRe = RegExp(r'#\[\s*cfg\s*\(\s*test\s*\)\s*\]');
        int pos = 0;
        while (pos < code.length) {
          final m = cfgTestRe.firstMatch(code.substring(pos));
          if (m == null) {
            out.write(code.substring(pos));
            break;
          }
          out.write(code.substring(pos, pos + m.start));
          int cur = pos + m.end;
          while (cur < code.length) {
            final ch = code.codeUnitAt(cur);
            if (ch == 0x3B) {
              // External `#[cfg(test)] mod tests;`
              cur++;
              break;
            }
            if (ch == 0x7B) {
              int depth = 1;
              cur++;
              while (cur < code.length && depth > 0) {
                final inner = code.codeUnitAt(cur);
                if (inner == 0x7B) {
                  depth++;
                } else if (inner == 0x7D) {
                  depth--;
                } else if (inner == 0x0A) {
                  out.write('\n');
                }
                cur++;
              }
              break;
            }
            if (ch == 0x0A) out.write('\n');
            cur++;
          }
          pos = cur;
        }
        return out.toString();
      }

      final unwrapOrExpectRe = RegExp(r'\.(?:unwrap|expect)\s*\(');
      List<String> scanProdUnwraps(String rawSrc) {
        final prodOnly = stripCfgTestItems(
          stripRustCommentsAndLiterals(rawSrc),
        );
        final lines = prodOnly.split('\n');
        final hits = <String>[];
        for (int idx = 0; idx < lines.length; idx++) {
          if (unwrapOrExpectRe.hasMatch(lines[idx])) {
            hits.add('line ${idx + 1}: ${lines[idx].trim()}');
          }
        }
        return hits;
      }

      // Self-verify scanner catches real production calls and ignores comments/strings/tests.
      expect(
        scanProdUnwraps('''
// a.unwrap()
/* nested /* b.expect("x") */ */
const S: &str = r#"c.unwrap()"#;
#[cfg(test)]
mod tests {
  #[test]
  fn ok() { Some(1).unwrap(); Some(2).expect("ok"); }
}
'''),
        isEmpty,
      );
      expect(
        scanProdUnwraps('fn bad() { let _ = Some(1).unwrap(); }').length,
        equals(1),
      );
      expect(
        scanProdUnwraps('fn bad2() { let _ = Some(1).expect("boom"); }').length,
        equals(1),
      );

      for (final crateSrcDir in const <String>[
        'rust/s3nomi_cli/src',
        'rust/s3nomi_frb_stub/src',
      ]) {
        final dir = Directory(crateSrcDir);
        expect(dir.existsSync(), isTrue, reason: 'Missing $crateSrcDir');
        for (final entity in dir.listSync(
          recursive: true,
          followLinks: false,
        )) {
          if (entity is! File) continue;
          final norm = entity.path.replaceAll('\\', '/');
          if (!norm.endsWith('.rs') ||
              norm.endsWith('/tests.rs') ||
              norm.endsWith('_test.rs') ||
              norm.endsWith('_tests.rs')) {
            continue;
          }
          final hits = scanProdUnwraps(entity.readAsStringSync());
          expect(
            hits,
            isEmpty,
            reason:
                '$norm must contain zero .unwrap( or .expect( in production code:\n${hits.join('\n')}',
          );
        }
      }
    });
  });

  group('Web COI, 256 MiB Shared WASM & Reverse-Proxy CORS Hygiene', () {
    test('web/mini-coi.js, web/flutter_service_worker.js, web/index.html, web/coi_bootstrap.js, web/share.html, and web/manifest.json prevent SW eviction, inline scripts, & premature boot', () {
      final indexHtml = File('web/index.html').readAsStringSync();
      final coiBootstrapJs = File('web/coi_bootstrap.js').readAsStringSync();
      final shareHtml = File('web/share.html').readAsStringSync();
      final miniCoi = File('web/mini-coi.js').readAsStringSync();
      final customFlutterSw = File('web/flutter_service_worker.js')
          .readAsStringSync();
      final manifestJson = jsonDecode(
        File('web/manifest.json').readAsStringSync(),
      ) as Map<String, dynamic>;

      expect(customFlutterSw, contains("importScripts('mini-coi.js')"));
      expect(customFlutterSw.contains('registration.unregister'), isFalse);

      expect(miniCoi.contains('LEGACY_FLUTTER_CACHES'), isFalse);
      expect(miniCoi.contains('flutter-app-manifest'), isFalse);
      expect(miniCoi.contains('flutter-temp-cache'), isFalse);
      expect(miniCoi.contains('flutter-app-cache'), isFalse);
      expect(miniCoi.contains('registration.unregister'), isFalse);
      expect(miniCoi, contains("'Cross-Origin-Opener-Policy', 'same-origin'"));
      expect(
        miniCoi,
        contains("'Cross-Origin-Embedder-Policy', 'require-corp'"),
      );
      expect(
        miniCoi,
        contains('reqUrl.origin !== globalScope.location.origin'),
      );

      // 36.1: Zero inline <script> blocks or inline on*= event handlers in web/index.html & web/share.html
      for (final entry in <String, String>{
        'web/index.html': indexHtml,
        'web/share.html': shareHtml,
      }.entries) {
        final scriptTags = RegExp(
          r'<script\b([^>]*)>([\s\S]*?)</script>',
          caseSensitive: false,
        ).allMatches(entry.value).toList();
        expect(scriptTags, isNotEmpty, reason: entry.key);
        for (final m in scriptTags) {
          expect(
            RegExp(r'\bsrc\s*=', caseSensitive: false).hasMatch(m.group(1)!),
            isTrue,
            reason:
                '${entry.key} must contain zero inline <script> blocks without src= (strict CSP): ${m.group(0)}',
          );
          expect(
            m.group(2)!.trim(),
            isEmpty,
            reason:
                '${entry.key} <script> tags must not contain non-whitespace inline code',
          );
        }
        expect(
          RegExp(
            r'<[a-z][^>]*\bon[a-z]+\s*=',
            caseSensitive: false,
          ).hasMatch(entry.value),
          isFalse,
          reason: '${entry.key} must contain zero inline on*= event attributes',
        );
      }
      expect(
        indexHtml,
        contains('<script src="coi_bootstrap.js" defer></script>'),
      );

      expect(
        coiBootstrapJs.contains('navigator.serviceWorker.controller != null'),
        isFalse,
      );
      expect(
        coiBootstrapJs,
        contains(
          'if (window.crossOriginIsolated || !navigator.serviceWorker || coiReloadAttempted)',
        ),
      );

      // 31.4: Synchronous currentScript capture & cache-bypassing SW registration in mini-coi.js
      final currentScriptReads = RegExp(r'\bcurrentScript\b')
          .allMatches(miniCoi)
          .length;
      final dCurrentScriptIdx = miniCoi.indexOf('d.currentScript');
      final getRegIdx = miniCoi.indexOf('s.getRegistration');
      final isolatedBranchIdx = miniCoi.indexOf(
        'if (globalScope.crossOriginIsolated)',
      );
      expect(
        dCurrentScriptIdx,
        isNonNegative,
        reason: 'web/mini-coi.js must capture d.currentScript synchronously',
      );
      expect(currentScriptReads, greaterThanOrEqualTo(1));
      expect(
        RegExp(r'\bd\.currentScript\b').allMatches(miniCoi).length,
        equals(1),
        reason: 'web/mini-coi.js must read d.currentScript exactly once synchronously (never inside async .then callbacks)',
      );
      expect(
        dCurrentScriptIdx,
        lessThan(isolatedBranchIdx),
        reason: 'd.currentScript must be captured before entering crossOriginIsolated branch',
      );
      expect(
        getRegIdx,
        equals(-1),
        reason: 'legacy flutter_service_worker.js migration removed (45.4)',
      );
      final registerCalls = RegExp(r'\bs\.register\s*\(')
          .allMatches(miniCoi)
          .length;
      final updateViaCacheNone = RegExp(r"updateViaCache\s*:\s*'none'")
          .allMatches(miniCoi)
          .length;
      expect(registerCalls, equals(1));
      expect(
        updateViaCacheNone,
        equals(registerCalls),
        reason: 's.register() call in web/mini-coi.js must pass updateViaCache: \'none\'',
      );

      // 31.4 / 36.1: Externalized COI bootstrap in web/coi_bootstrap.js waits on SW ready with generous fallback + WCAG AAA DOM diagnostic
      expect(
        RegExp(r'setTimeout\s*\(\s*loadFlutterBootstrap\s*,\s*1800\s*\)')
            .hasMatch(coiBootstrapJs),
        isFalse,
        reason: 'Hardcoded 1800ms COI race must be removed from web/coi_bootstrap.js',
      );
      expect(coiBootstrapJs.contains('1800'), isFalse);
      expect(coiBootstrapJs, contains('navigator.serviceWorker.ready'));
      expect(coiBootstrapJs, contains('COI_SW_FALLBACK_TIMEOUT_MS = 8000'));
      expect(coiBootstrapJs, contains('s3nomi-coi-diagnostic'));
      expect(coiBootstrapJs, contains("setAttribute('role', 'alert')"));
      expect(
        coiBootstrapJs,
        contains("setAttribute('aria-live', 'assertive')"),
      );
      expect(coiBootstrapJs, contains('#ffd54f'));
      expect(coiBootstrapJs, contains('#ffffff'));
      expect(coiBootstrapJs, contains('#1b1f24'));
      expect(coiBootstrapJs, contains("minWidth = '48px'"));
      expect(coiBootstrapJs, contains("minHeight = '48px'"));
      expect(coiBootstrapJs, contains('Cross-Origin Isolation Unavailable'));
      expect(coiBootstrapJs.contains('innerHTML'), isFalse);
      expect(coiBootstrapJs.contains('eval('), isFalse);

      expect(indexHtml, contains('<title>s3nomi</title>'));
      expect(indexHtml, contains('content="s3nomi"'));
      expect(indexHtml.contains('A new Flutter project.'), isFalse);
      expect(manifestJson['name'], equals('s3nomi'));
      expect(manifestJson['short_name'], equals('s3nomi'));
      expect(
        '${manifestJson['description']}'.contains('A new Flutter project'),
        isFalse,
      );
    });

    test('Shared WebAssembly.Memory is bounded to 4096 pages (256 MiB) in both JS glue and compiled .wasm binary', () {
      final buildScript = File('tool/build_web_wasm.sh');
      expect(buildScript.existsSync(), isTrue);
      final buildScriptSrc = buildScript.readAsStringSync();
      expect(buildScriptSrc, contains('MAX_WASM_MEMORY_BYTES=268435456'));
      expect(
        buildScriptSrc,
        contains('--max-memory=\${MAX_WASM_MEMORY_BYTES}'),
      );

      final syntaxCheck = Process.runSync('bash', <String>[
        '-n',
        'tool/build_web_wasm.sh',
      ]);
      expect(syntaxCheck.exitCode, equals(0), reason: '${syntaxCheck.stderr}');
      final driveSyntax = Process.runSync('bash', <String>[
        '-n',
        'tool/drive_chrome.sh',
      ]);
      expect(driveSyntax.exitCode, equals(0), reason: '${driveSyntax.stderr}');
      for (final oobScript in const <String>[
        'tool/build_oob_wasm.sh',
        'tool/build_oob_wasm_it.sh',
      ]) {
        final oobSyntax = Process.runSync('bash', <String>['-n', oobScript]);
        expect(
          oobSyntax.exitCode,
          equals(0),
          reason: '$oobScript syntax error: ${oobSyntax.stderr}',
        );
      }

      final wasmJs = File('web/pkg/rust_lib_s3nomi_app.js').readAsStringSync();
      expect(wasmJs.contains('maximum:16384'), isFalse);
      expect(
        RegExp(
          r'new WebAssembly\.Memory\(\{[^}]*maximum:\s*4096\b[^}]*shared:\s*true',
        ).hasMatch(wasmJs),
        isTrue,
        reason: 'web/pkg/rust_lib_s3nomi_app.js must cap shared WebAssembly.Memory to 4096 pages (256 MiB)',
      );

      final wasmBytes = File('web/pkg/rust_lib_s3nomi_app_bg.wasm')
          .readAsBytesSync();
      final memLimits = _readWasmImportedMemoryLimits(wasmBytes);
      expect(
        memLimits,
        isNotNull,
        reason: 'Expected imported shared memory in .wasm binary',
      );
      expect(memLimits!.flags & 0x03, equals(0x03));
      expect(memLimits.maxPages, equals(kExpectedSharedWasmMaxPages));

      // 36.1: Zero-eval CSP compatibility for FRB WorkerPool + RustLib.init on Web
      expect(
        buildScriptSrc,
        contains('globalThis.wasm_bindgen = wasm_bindgen;'),
      );
      final buildItScriptSrc = File('tool/build_web_wasm_it.sh')
          .readAsStringSync();
      expect(
        buildItScriptSrc,
        contains('globalThis.wasm_bindgen = wasm_bindgen;'),
      );
      expect(wasmJs, contains('globalThis.wasm_bindgen = wasm_bindgen;'));

      final apiModRs = File('rust/src/api/mod.rs').readAsStringSync();
      expect(apiModRs, contains('resolve_wasm_worker_script_src'));
      expect(
        RegExp(r'SimpleThreadPool::new\s*\(\s*Some\([^)]*\)\s*,\s*None')
            .hasMatch(apiModRs),
        isFalse,
        reason: 'rust/src/api/mod.rs must supply explicit script_src to SimpleThreadPool::new so FRB script_path() never calls js_sys::eval under strict CSP',
      );

      final mainDart = File('lib/main.dart').readAsStringSync();
      expect(mainDart, contains('loadCspSafeWebRustLib'));
      expect(
        mainDart,
        contains('RustLib.init(externalLibrary: webExternalLib)'),
      );
      expect(mainDart, isNot(contains('scrubLegacyKeychainSecrets')));
      expect(mainDart, isNot(contains('hydrateKeychainSecretsIntoSession')));
      for (final loaderPath in const <String>[
        'lib/src/utils/csp_rust_lib_loader.dart',
        'lib/src/utils/csp_rust_lib_loader_io.dart',
        'lib/src/utils/csp_rust_lib_loader_web.dart',
      ]) {
        final f = File(loaderPath);
        expect(f.existsSync(), isTrue, reason: 'Missing $loaderPath');
        final loaderSrc = f.readAsStringSync();
        expect(loaderSrc, isNot(contains('dart:js_interop_unsafe')));
        expect(loaderSrc, isNot(contains('jsEval')));
      }
    });

    test('Production Nginx, Caddy, Rust S3 types, S3MockEngine, and Web E2E harness expose all 27 required s3nomi CORS headers in lockstep without x-s3nomi-* wildcards', () {
      final nginxConf = File('deploy/nginx/s3nomi.conf').readAsStringSync();
      final caddyConf = File('deploy/caddy/Caddyfile').readAsStringSync();
      final rustTypesRs = File('rust/src/s3_client/types.rs')
          .readAsStringSync();
      final mockEngineDart = File('test/support/s3_mock_engine.dart')
          .readAsStringSync();
      final e2eHarnessJs = File('test/web/browser_e2e_harness.mjs')
          .readAsStringSync();

      const requiredExposedHeaders = <String>[
        'etag',
        'date',
        'retry-after',
        'content-range',
        'accept-ranges',
        'content-length',
        'x-amz-request-id',
        'x-amz-meta-datamap',
        'x-amz-meta-batch-offset',
        'x-amz-meta-file-length',
        'x-amz-meta-standalone',
        'x-amz-meta-s3n-bind',
        'x-s3nomi-tenant-id',
        'x-s3nomi-tenant-used-bytes',
        'x-s3nomi-tenant-quota-bytes',
        'x-s3nomi-tenant-monthly-used-bytes',
        'x-s3nomi-tenant-monthly-quota-bytes',
        'x-s3nomi-has-more',
        'x-s3nomi-next-cursor',
        'x-s3nomi-stream',
        'x-s3nomi-pending-notices',
        'x-s3nomi-deactivation-reason',
        'x-s3nomi-versioning-mode',
        'x-s3nomi-spooled',
        'x-s3nomi-share-expires-at-ms',
        'x-s3nomi-share-remaining-opens',
        'x-s3nomi-shares-eligible',
        'x-s3nomi-devnet',
      ];
      expect(requiredExposedHeaders.length, equals(28));
      final expectedSet = requiredExposedHeaders.toSet();

      Set<String> parseHeaderList(String raw) => raw
          .split(',')
          .map((h) => h.trim().toLowerCase())
          .where((h) => h.isNotEmpty)
          .toSet();

      for (final (label, conf) in <_NamedConf>[
        ('deploy/nginx/s3nomi.conf', nginxConf),
        ('deploy/caddy/Caddyfile', caddyConf),
      ]) {
        final lower = conf.toLowerCase();
        expect(lower, contains('cross-origin-opener-policy'), reason: label);
        expect(lower, contains('same-origin'), reason: label);
        expect(lower, contains('cross-origin-embedder-policy'), reason: label);
        expect(lower, contains('require-corp'), reason: label);
        expect(lower, contains('cross-origin-resource-policy'), reason: label);
        expect(lower, contains('cross-origin'), reason: label);
        expect(lower, contains('cache-control'), reason: label);
        expect(lower, contains('access-control-expose-headers'), reason: label);
        expect(lower, contains('x-amz-meta-s3n-bind'), reason: label);
        for (final line in conf.split('\n')) {
          final trimmed = line.trim();
          if (trimmed.startsWith('#')) continue;
          expect(
            trimmed.toLowerCase().contains('x-s3nomi-*'),
            isFalse,
            reason:
                '$label must enumerate x-s3nomi-tenant-* headers explicitly instead of x-s3nomi-*',
          );
        }
        for (final h in requiredExposedHeaders) {
          expect(
            lower,
            contains(h),
            reason: '$label missing exposed header $h',
          );
        }
      }

      final nginxExposeMatch = RegExp(
        r'add_header\s+Access-Control-Expose-Headers\s+"([^"]+)"\s+always;',
      ).firstMatch(nginxConf);
      expect(nginxExposeMatch, isNotNull);
      expect(parseHeaderList(nginxExposeMatch!.group(1)!), equals(expectedSet));

      final caddyExposeMatch = RegExp(
        r'Access-Control-Expose-Headers\s+"([^"]+)"',
      ).firstMatch(caddyConf);
      expect(caddyExposeMatch, isNotNull);
      expect(parseHeaderList(caddyExposeMatch!.group(1)!), equals(expectedSet));

      final rustExposeMatch = RegExp(
        r'pub\s+const\s+S3NOMI_REQUIRED_CORS_EXPOSE_HEADERS\s*:\s*&str\s*=\s*"([^"]+)"\s*;',
      ).firstMatch(rustTypesRs);
      expect(rustExposeMatch, isNotNull);
      expect(parseHeaderList(rustExposeMatch!.group(1)!), equals(expectedSet));

      final mockExposedSet = kS3MockCorsExposedHeaders
          .map((h) => h.toLowerCase())
          .toSet();
      expect(
        mockExposedSet,
        equals(expectedSet),
        reason: 'S3MockEngine CORS exposed headers must stay in 100% 27-header lockstep with reverse-proxy configs',
      );
      expect(mockEngineDart, contains('x-amz-meta-s3n-bind'));

      final harnessExposeMatch = RegExp(
        r'const\s+REQUIRED_CORS_EXPOSE_HEADERS\s*=\s*([\s\S]*?);',
      ).firstMatch(e2eHarnessJs);
      expect(harnessExposeMatch, isNotNull);
      final harnessExposeJoined = RegExp(r"'([^']+)'")
          .allMatches(harnessExposeMatch!.group(1)!)
          .map((m) => m.group(1)!)
          .join('');
      expect(parseHeaderList(harnessExposeJoined), equals(expectedSet));
      expect(e2eHarnessJs, contains("'x-amz-meta-s3n-bind'"));

      const expectedAllowHeaders = <String>[
        'authorization',
        'cache-control',
        'pragma',
        'content-type',
        'range',
        'if-match',
        'if-none-match',
        'if-range',
        'x-amz-date',
        'x-amz-content-sha256',
        'x-amz-meta-x-amz-key',
        'x-amz-meta-x-amz-key-v2',
        'x-amz-meta-s3n-bind',
        'x-s3nomi-sync',
        'x-s3nomi-standalone',
        'x-s3nomi-versioning-mode',
        'x-s3nomi-share-revoke-token',
        'x-amz-copy-source',
        'x-amz-metadata-directive',
        'x-amz-meta-standalone',
        'amz-sdk-invocation-id',
      ];
      expect(expectedAllowHeaders.length, equals(21));
      final expectedAllowSet = expectedAllowHeaders.toSet();

      final nginxAllowMatch = RegExp(
        r'add_header\s+Access-Control-Allow-Headers\s+"([^"]+)"\s+always;',
      ).firstMatch(nginxConf);
      expect(nginxAllowMatch, isNotNull);
      final nginxAllowSet = parseHeaderList(nginxAllowMatch!.group(1)!);
      expect(
        nginxAllowSet,
        equals(expectedAllowSet),
        reason: 'deploy/nginx/s3nomi.conf Access-Control-Allow-Headers must match exact 21-header allowlist',
      );
      final caddyAllowMatch = RegExp(
        r'Access-Control-Allow-Headers\s+"([^"]+)"',
      ).firstMatch(caddyConf);
      expect(caddyAllowMatch, isNotNull);
      final caddyAllowSet = parseHeaderList(caddyAllowMatch!.group(1)!);
      expect(
        caddyAllowSet,
        equals(expectedAllowSet),
        reason: 'deploy/caddy/Caddyfile Access-Control-Allow-Headers must match exact 21-header allowlist',
      );

      final harnessAllowListMatch = RegExp(
        r'const\s+ALLOWED_CORS_HEADERS_LIST\s*=\s*\[([\s\S]*?)\];',
      ).firstMatch(e2eHarnessJs);
      expect(harnessAllowListMatch, isNotNull);
      final harnessAllowListSet = RegExp(r"'([^']+)'")
          .allMatches(harnessAllowListMatch!.group(1)!)
          .map((m) => m.group(1)!.trim().toLowerCase())
          .where((h) => h.isNotEmpty)
          .toSet();
      expect(
        harnessAllowListSet,
        equals(expectedAllowSet),
        reason: 'test/web/browser_e2e_harness.mjs ALLOWED_CORS_HEADERS_LIST must match exact 21-header allowlist',
      );
      expect(harnessAllowListSet, isNot(contains('x-amz-meta-sync')));

      final harnessAllowHeaderMatch = RegExp(
        r'const\s+ALLOWED_CORS_ALLOW_HEADERS\s*=\s*([\s\S]*?);',
      ).firstMatch(e2eHarnessJs);
      expect(harnessAllowHeaderMatch, isNotNull);
      final harnessAllowHeaderJoined = RegExp(r"'([^']+)'")
          .allMatches(harnessAllowHeaderMatch!.group(1)!)
          .map((m) => m.group(1)!)
          .join('');
      final harnessAllowHeaderSet = parseHeaderList(harnessAllowHeaderJoined);
      expect(
        harnessAllowHeaderSet,
        equals(expectedAllowSet),
        reason: 'test/web/browser_e2e_harness.mjs ALLOWED_CORS_ALLOW_HEADERS must match exact 21-header allowlist',
      );
      expect(harnessAllowHeaderSet, isNot(contains('x-amz-meta-sync')));
    });

    test('Production Nginx and Caddy revalidate un-hashed Dart/WASM entrypoints, enforce strict hash-free CSP, and preserve Nginx per-location security headers', () {
      final nginxConf = File('deploy/nginx/s3nomi.conf').readAsStringSync();
      final caddyConf = File('deploy/caddy/Caddyfile').readAsStringSync();
      final e2eHarnessJs = File('test/web/browser_e2e_harness.mjs')
          .readAsStringSync();

      const expectedStrictCsp =
          "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; "
          "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
          "font-src 'self' data:; connect-src 'self' https://s3.s3nomi.net https://s3nomi.net; "
          "worker-src 'self' blob:; manifest-src 'self'; object-src 'none'; "
          "base-uri 'self'; form-action 'none'; frame-ancestors 'none'";

      const expectedShareCsp =
          "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; "
          "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
          "font-src 'self' data:; connect-src 'self' https: wss:; "
          "worker-src 'self' blob:; base-uri 'none'; form-action 'none'; "
          "frame-ancestors 'none'";

      expect(expectedStrictCsp, isNot(contains("'unsafe-eval'")));
      expect(
        RegExp(r"script-src\s+[^;]*'unsafe-inline'")
            .hasMatch(expectedStrictCsp),
        isFalse,
      );
      expect(
        RegExp(r"script-src\s+[^;]*'sha256-").hasMatch(expectedStrictCsp),
        isFalse,
      );

      const revalidatedAssetPaths = <String>[
        '/index.html',
        '/coi_bootstrap.js',
        '/share.html',
        '/share.js',
        '/flutter_bootstrap.js',
        '/flutter.js',
        '/mini-coi.js',
        '/flutter_service_worker.js',
        '/manifest.json',
        '/version.json',
        '/web-assets-manifest.json',
        '/main.dart.js',
        '/main.dart.wasm',
        '/main.dart.mjs',
        '/pkg/rust_lib_s3nomi_app.js',
        '/pkg/rust_lib_s3nomi_app_bg.wasm',
        '/pkg-oob/s3nomi_oob_wasm.js',
        '/pkg-oob/s3nomi_oob_wasm_bg.wasm',
      ];

      // 1. Nginx: verify entrypoint `location ~*` regex matches every un-hashed
      //    Dart/WASM/bootstrap asset, keeps ETag/Last-Modified enabled, and
      //    re-declares all server-level security headers (including strict CSP)
      //    with `always` inside Server 1 AND every `location` block that uses `add_header`.
      final nginxLower = nginxConf.toLowerCase();
      expect(nginxLower, isNot(contains('etag off')));
      expect(nginxLower, isNot(contains('if_modified_since off')));

      final server1Start = nginxConf.indexOf('server {');
      final firstLocIdx = nginxConf.indexOf('location ', server1Start);
      expect(server1Start, isNonNegative);
      expect(firstLocIdx, greaterThan(server1Start));
      final nginxServer1HeaderBlock = nginxConf.substring(
        server1Start,
        firstLocIdx,
      );

      final nginxLocationMatches = RegExp(
        r'location\s+~\*\s+(\S+)\s*\{([\s\S]*?)\}',
      ).allMatches(nginxConf).toList();
      expect(
        nginxLocationMatches,
        isNotEmpty,
        reason: 'Expected Nginx entrypoint regex location block in deploy/nginx/s3nomi.conf',
      );
      final nginxLocationMatch = nginxLocationMatches.first;
      final nginxPattern = nginxLocationMatch.group(1)!;
      final nginxLocationBody = nginxLocationMatch.group(2)!;
      final nginxMatchers = nginxLocationMatches
          .map((m) => RegExp(m.group(1)!, caseSensitive: false))
          .toList();
      for (final assetPath in revalidatedAssetPaths) {
        expect(
          nginxMatchers.any((m) => m.hasMatch(assetPath)),
          isTrue,
          reason:
              'Nginx entrypoint location regexes (starting with $nginxPattern) must match $assetPath',
        );
      }

      String extractBraceBlock(String conf, String headerPrefix) {
        final idx = conf.indexOf(headerPrefix);
        expect(idx, isNonNegative, reason: 'Missing block $headerPrefix');
        final openIdx = conf.indexOf('{', idx + headerPrefix.length);
        expect(openIdx, isNonNegative);
        int depth = 0;
        for (int i = openIdx; i < conf.length; i++) {
          if (conf[i] == '{') {
            depth++;
          } else if (conf[i] == '}') {
            depth--;
            if (depth == 0) {
              return conf.substring(openIdx + 1, i);
            }
          }
        }
        fail('Unclosed brace block for $headerPrefix');
      }

      final shareLocBody = extractBraceBlock(nginxConf, 'location ^~ /s/');
      final sharesApiLocBody = extractBraceBlock(
        nginxConf,
        'location ^~ /_s3nomi/shares/',
      );

      final cspHeaderPattern = RegExp(
        'add_header\\s+Content-Security-Policy\\s+"${RegExp.escape(expectedStrictCsp)}"\\s+always;',
      );
      final shareCspHeaderPattern = RegExp(
        'add_header\\s+Content-Security-Policy\\s+"${RegExp.escape(expectedShareCsp)}"\\s+always;',
      );
      final xFramePattern = RegExp(
        r'add_header\s+X-Frame-Options\s+"DENY"\s+always;',
      );
      final permissionsPattern = RegExp(
        r'add_header\s+Permissions-Policy\s+"camera=\(\), microphone=\(\), geolocation=\(\)"\s+always;',
      );

      final requiredHeaderPatterns = <String, RegExp>{
        'Cross-Origin-Opener-Policy': RegExp(
          r'add_header\s+Cross-Origin-Opener-Policy\s+"same-origin"\s+always;',
        ),
        'Cross-Origin-Embedder-Policy': RegExp(
          r'add_header\s+Cross-Origin-Embedder-Policy\s+"require-corp"\s+always;',
        ),
        'Cross-Origin-Resource-Policy': RegExp(
          r'add_header\s+Cross-Origin-Resource-Policy\s+"same-origin"\s+always;',
        ),
        'X-Content-Type-Options': RegExp(
          r'add_header\s+X-Content-Type-Options\s+"nosniff"\s+always;',
        ),
        'X-Frame-Options': xFramePattern,
        'Referrer-Policy': RegExp(
          r'add_header\s+Referrer-Policy\s+"strict-origin-when-cross-origin"\s+always;',
        ),
        'Permissions-Policy': permissionsPattern,
        'Content-Security-Policy': cspHeaderPattern,
        'Strict-Transport-Security': RegExp(
          r'add_header\s+Strict-Transport-Security\s+"max-age=63072000; includeSubDomains; preload"\s+always;',
        ),
        'Cache-Control': RegExp(
          r'add_header\s+Cache-Control\s+"no-cache, must-revalidate"\s+always;',
        ),
      };
      for (final entry in requiredHeaderPatterns.entries) {
        if (entry.key != 'Cache-Control') {
          expect(
            entry.value.hasMatch(nginxServer1HeaderBlock),
            isTrue,
            reason:
                'Nginx Server 1 block must declare ${entry.key} with `always`',
          );
        }
        expect(
          entry.value.hasMatch(nginxLocationBody),
          isTrue,
          reason:
              'Nginx entrypoint location block must declare ${entry.key} with `always` so server-level add_header suppression does not drop security headers',
        );
      }

      for (final (locLabel, locBody) in <String, String>{
        'location ^~ /s/': shareLocBody,
        'location ^~ /_s3nomi/shares/': sharesApiLocBody,
      }.entries.map((e) => (e.key, e.value))) {
        expect(
          shareCspHeaderPattern.hasMatch(locBody),
          isTrue,
          reason:
              '$locLabel must re-declare strict share Content-Security-Policy always;',
        );
        expect(
          xFramePattern.hasMatch(locBody),
          isTrue,
          reason: '$locLabel must re-declare X-Frame-Options DENY always;',
        );
        expect(
          permissionsPattern.hasMatch(locBody),
          isTrue,
          reason: '$locLabel must re-declare Permissions-Policy always;',
        );
        expect(
          RegExp(r'add_header\s+Referrer-Policy\s+"no-referrer"\s+always;')
              .hasMatch(locBody),
          isTrue,
          reason:
              '$locLabel must preserve Referrer-Policy "no-referrer" always;',
        );
      }

      // Ensure static fallback `location /` in the web app server block does not
      // declare partial `add_header` directives that would suppress server headers.
      final nginxWebStaticFallback = RegExp(
        r'location\s+/\s*\{\s*try_files\s+\$uri\s+\$uri/\s+/index\.html;\s*\}',
      ).firstMatch(nginxConf);
      expect(
        nginxWebStaticFallback,
        isNotNull,
        reason: 'Expected static SPA fallback `location /` without partial add_header overrides',
      );
      expect(nginxConf, contains('location ^~ /s/'));
      expect(nginxConf, contains('try_files /share.html =404;'));
      expect(nginxConf, contains('location ^~ /_s3nomi/shares/'));

      // 2. Caddy: verify `@entrypoints` matcher covers `/` and every un-hashed
      //    Dart/WASM/bootstrap asset with `Cache-Control "no-cache, must-revalidate"`,
      //    while enforcing strict hash-free CSP, X-Frame-Options, Permissions-Policy,
      //    HSTS, Referrer-Policy, and COI headers.
      final caddyEntrypointsMatch = RegExp(r'@entrypoints\s+path\s+([^\n]+)')
          .firstMatch(caddyConf);
      expect(
        caddyEntrypointsMatch,
        isNotNull,
        reason: 'Expected `@entrypoints path ...` matcher in deploy/caddy/Caddyfile',
      );
      final caddyPaths = caddyEntrypointsMatch!
          .group(1)!
          .trim()
          .split(RegExp(r'\s+'))
          .toSet();
      final caddyShareEntrypointsMatch = RegExp(
        r'@share_entrypoints\s+path\s+([^\n]+)',
      ).firstMatch(caddyConf);
      if (caddyShareEntrypointsMatch != null) {
        caddyPaths.addAll(
          caddyShareEntrypointsMatch.group(1)!.trim().split(RegExp(r'\s+')),
        );
      }
      expect(caddyPaths, contains('/'));
      for (final assetPath in revalidatedAssetPaths) {
        expect(
          caddyPaths,
          contains(assetPath),
          reason: 'Caddy @entrypoints matcher missing $assetPath',
        );
      }
      expect(
        RegExp(
          r'header\s+@entrypoints\s+Cache-Control\s+"no-cache, must-revalidate"',
        ).hasMatch(caddyConf),
        isTrue,
      );
      // Ensure Caddyfile has balanced braces (excluding `#` comment lines).
      int caddyBraceDepth = 0;
      for (final rawLine in caddyConf.split('\n')) {
        final line = rawLine.trim();
        if (line.startsWith('#')) continue;
        for (int i = 0; i < line.length; i++) {
          if (line[i] == '{') caddyBraceDepth++;
          if (line[i] == '}') caddyBraceDepth--;
          expect(
            caddyBraceDepth,
            greaterThanOrEqualTo(0),
            reason: 'Unbalanced closing brace in deploy/caddy/Caddyfile: $line',
          );
        }
      }
      expect(
        caddyBraceDepth,
        equals(0),
        reason: 'Unclosed block brace in deploy/caddy/Caddyfile',
      );
      final caddyAppHeaderBlock = extractBraceBlock(
        extractBraceBlock(caddyConf, 'app.s3nomi.example.com'),
        'header',
      );
      expect(
        caddyAppHeaderBlock,
        contains(
          'Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"',
        ),
      );
      expect(
        caddyConf,
        contains('Content-Security-Policy "$expectedStrictCsp"'),
      );
      expect(
        caddyConf,
        contains('Content-Security-Policy "$expectedShareCsp"'),
      );
      expect(caddyConf, contains('trusted_proxies 127.0.0.1/8 ::1'));
      expect(caddyConf, contains('header_up X-Real-IP {client_ip}'));
      expect(caddyConf, contains('x-s3nomi-spooled'));
      expect(nginxConf, contains('x-s3nomi-spooled'));
      expect(caddyConf, contains('X-Frame-Options "DENY"'));
      expect(
        caddyConf,
        contains(
          'Permissions-Policy "camera=(), microphone=(), geolocation=()"',
        ),
      );
      expect(
        caddyConf,
        contains('Referrer-Policy "strict-origin-when-cross-origin"'),
      );
      expect(
        caddyConf,
        contains(
          'Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"',
        ),
      );
      expect(caddyConf, contains('@share_drop path /s/*'));
      expect(caddyConf, contains('rewrite * /share.html'));
      expect(caddyConf, contains('@public_share_read'));

      // Verify share-only Nginx vhost omits COOP/COEP, adds X-Robots-Tag at server
      // and header-overriding location levels, and redirects apex `/` to s3nomi.net.
      final s3nomiLinkDirectiveIdx = nginxConf.indexOf(
        'server_name s3nomi.link;',
      );
      expect(s3nomiLinkDirectiveIdx, isNonNegative);
      final s3nomiLinkServerStart = nginxConf.lastIndexOf(
        'server {',
        s3nomiLinkDirectiveIdx,
      );
      expect(s3nomiLinkServerStart, isNonNegative);
      final nginxLinkServerBlock = extractBraceBlock(
        nginxConf.substring(s3nomiLinkServerStart),
        'server',
      );
      expect(
        nginxLinkServerBlock,
        isNot(contains('Cross-Origin-Embedder-Policy')),
      );
      expect(
        nginxLinkServerBlock,
        isNot(contains('Cross-Origin-Opener-Policy')),
      );
      expect(
        nginxLinkServerBlock,
        contains(
          'add_header X-Robots-Tag                 "noindex, nofollow, noarchive" always;',
        ),
      );
      expect(nginxLinkServerBlock, contains('return 308 https://s3nomi.net;'));
      expect(
        shareLocBody,
        contains(
          'add_header X-Robots-Tag                 "noindex, nofollow, noarchive" always;',
        ),
      );
      expect(
        sharesApiLocBody,
        contains(
          'add_header X-Robots-Tag                 "noindex, nofollow, noarchive" always;',
        ),
      );
      final nginxShareEntryLocBody = extractBraceBlock(
        nginxLinkServerBlock,
        r'location ~* ^/(share\.html',
      );
      expect(
        nginxShareEntryLocBody,
        contains(
          'add_header X-Robots-Tag                 "noindex, nofollow, noarchive" always;',
        ),
      );

      // Verify Date and Retry-After are exposed on S3 gateway CORS headers in both configs.
      final nginxExposeMatch = RegExp(
        r'add_header\s+Access-Control-Expose-Headers\s+"([^"]+)"\s+always;',
      ).firstMatch(nginxConf);
      expect(nginxExposeMatch, isNotNull);
      final nginxExposed = nginxExposeMatch!
          .group(1)!
          .split(RegExp(r',\s*'))
          .toSet();
      expect(nginxExposed, containsAll(<String>['Date', 'Retry-After']));

      final caddyExposeMatch = RegExp(
        r'Access-Control-Expose-Headers\s+"([^"]+)"',
      ).firstMatch(caddyConf);
      expect(caddyExposeMatch, isNotNull);
      final caddyExposed = caddyExposeMatch!
          .group(1)!
          .split(RegExp(r',\s*'))
          .toSet();
      expect(caddyExposed, containsAll(<String>['Date', 'Retry-After']));

      // Verify hybrid-PQ TLS 1.3 parity across all Caddy vhosts (match non-comment
      // vhost block headers so top-of-file comments never shadow real vhosts).
      for (final vhost in const <String>[
        'app.s3nomi.example.com',
        'www.s3nomi.link',
        's3nomi.link',
        's3.s3nomi.example.com',
      ]) {
        final vhostHeaderMatch = RegExp(
          '^${RegExp.escape(vhost)}\\s*\\{',
          multiLine: true,
        ).firstMatch(caddyConf);
        expect(
          vhostHeaderMatch,
          isNotNull,
          reason: 'Missing Caddy vhost block header for $vhost',
        );
        final vhostBody = extractBraceBlock(
          caddyConf.substring(vhostHeaderMatch!.start),
          vhost,
        );
        final tlsBody = extractBraceBlock(vhostBody, 'tls');
        expect(
          tlsBody,
          contains('protocols tls1.3'),
          reason: '$vhost must enforce TLS 1.3',
        );
        expect(
          tlsBody,
          contains('curves x25519mlkem768 x25519'),
          reason:
              '$vhost must enforce hybrid-PQ X25519MLKEM768 curve preference',
        );
      }

      // 3. Browser E2E harness mirrors COI_ENTRYPOINTS and strict hash-free CSP without inline scripts.
      expect(e2eHarnessJs, contains("'/coi_bootstrap.js'"));
      expect(e2eHarnessJs, contains("'/web-assets-manifest.json'"));
      expect(e2eHarnessJs, contains("script-src 'self' 'wasm-unsafe-eval'"));
      expect(e2eHarnessJs, isNot(contains("'unsafe-eval'")));
      expect(e2eHarnessJs, contains('securitypolicyviolation'));
    });

    test('web/web-assets-manifest.json deterministically inventories shipped Web Vault assets with valid SHA-256 and BLAKE3 digests', () async {
      final manifestFile = File('web/web-assets-manifest.json');
      expect(
        manifestFile.existsSync(),
        isTrue,
        reason: 'Missing deterministic web/web-assets-manifest.json',
      );
      final rawManifest = manifestFile.readAsStringSync();
      expect(rawManifest.endsWith('\n'), isTrue);

      final parsed = jsonDecode(rawManifest) as Map<String, dynamic>;
      expect(parsed['schema'], equals('s3nomi-web-assets-v1'));
      final assets = (parsed['assets'] as Map<String, dynamic>);
      final keys = assets.keys.toList();
      final sortedKeys = [...keys]..sort();
      expect(
        keys,
        equals(sortedKeys),
        reason: 'Asset keys must be canonically sorted',
      );
      expect(keys, isNot(contains('web-assets-manifest.json')));
      expect(keys, isNot(contains('pkg/package.json')));
      expect(keys, isNot(contains('pkg-oob/package.json')));
      expect(keys.any((k) => k.endsWith('.gitignore')), isFalse);

      for (final requiredAsset in const <String>[
        'index.html',
        'coi_bootstrap.js',
        'mini-coi.js',
        'share.html',
        'share.js',
        'flutter_service_worker.js',
        'manifest.json',
        'favicon.png',
        'favicon.svg',
        'icons/Icon-192.png',
        'icons/Icon-512.png',
        'icons/Icon-maskable-192.png',
        'icons/Icon-maskable-512.png',
        'pkg/rust_lib_s3nomi_app.js',
        'pkg/rust_lib_s3nomi_app_bg.wasm',
        'pkg-oob/s3nomi_oob_wasm.js',
        'pkg-oob/s3nomi_oob_wasm_bg.wasm',
      ]) {
        expect(
          keys,
          contains(requiredAsset),
          reason: 'web/web-assets-manifest.json missing $requiredAsset',
        );
      }

      const allowedSurfaces = <String>{'vault', 'share', 'shared'};
      final hex64 = RegExp(r'^[0-9a-f]{64}$');
      for (final entry in assets.entries) {
        final rel = entry.key;
        final meta = entry.value as Map<String, dynamic>;
        expect(
          allowedSurfaces,
          contains(meta['surface']),
          reason: 'Invalid surface tag for web/$rel: ${meta['surface']}',
        );
        if (rel == 'share.html' || rel == 'share.js') {
          expect(meta['surface'], equals('share'));
        } else if (rel == 'favicon.png' ||
            rel.startsWith('pkg-oob/') ||
            rel.startsWith('icons/')) {
          expect(meta['surface'], equals('shared'));
        } else {
          expect(meta['surface'], equals('vault'));
        }
        final assetFile = File('web/$rel');
        expect(assetFile.existsSync(), isTrue, reason: 'Missing web/$rel');
        final bytes = assetFile.readAsBytesSync();
        expect(
          meta['size'],
          equals(bytes.length),
          reason: 'Size mismatch for web/$rel',
        );
        expect(
          meta['sha256'],
          equals(crypto_pkg.sha256.convert(bytes).toString()),
          reason: 'SHA-256 mismatch for web/$rel',
        );
        expect(
          hex64.hasMatch('${meta['blake3']}'),
          isTrue,
          reason: 'Invalid BLAKE3 hex digest for web/$rel: ${meta['blake3']}',
        );
      }

      // 42.4: No shipped WASM bundle may leak local host paths, and no Cargo manifest
      // or generated package.json may retain stale `LicenseRef-Proprietary` metadata.
      final hostPathLeak = RegExp(
        r'(/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/|/root/|C:\\Users\\)',
      );
      for (final wasmRel in const <String>[
        'web/pkg/rust_lib_s3nomi_app_bg.wasm',
        'web/pkg-oob/s3nomi_oob_wasm_bg.wasm',
      ]) {
        final rawLatin1 = latin1.decode(File(wasmRel).readAsBytesSync());
        expect(
          hostPathLeak.hasMatch(rawLatin1),
          isFalse,
          reason:
              '$wasmRel must not embed host filesystem paths (--remap-path-prefix)',
        );
      }
      for (final manifestPath in const <String>[
        'rust/Cargo.toml',
        'rust/s3nomi_cli/Cargo.toml',
        'rust/s3nomi_inspection/Cargo.toml',
        'rust/s3nomi_loader_verify/Cargo.toml',
        'rust/s3nomi_frb_stub/Cargo.toml',
        'rust/s3nomi_oob_wasm/Cargo.toml',
        'web/pkg/package.json',
        'web/pkg-oob/package.json',
      ]) {
        final text = File(manifestPath).readAsStringSync();
        expect(
          text,
          isNot(contains('LicenseRef-Proprietary')),
          reason: '$manifestPath must use dual MIT OR Apache-2.0 licensing',
        );
      }

      if (!Platform.isWindows) {
        final checkRes = await Process.run('./tool/dev.sh', const <String>[
          'web-manifest',
          '--check',
        ]);
        expect(
          checkRes.exitCode,
          equals(0),
          reason:
              './tool/dev.sh web-manifest --check failed:\n${checkRes.stdout}\n${checkRes.stderr}',
        );
      }
    });

    test('Offline OFL-1.1 fonts are bundled in pubspec.yaml and web/ has zero external font/CDN URLs', () {
      final pubspecText = File('pubspec.yaml').readAsStringSync();
      for (final fontAsset in const <String>[
        'assets/fonts/OFL-1.1.txt',
        'assets/fonts/NotoSans-Regular.ttf',
        'assets/fonts/NotoSans-Bold.ttf',
        'assets/fonts/NotoSansArabic-Regular.ttf',
        'assets/fonts/NotoSansDevanagari-Regular.ttf',
        'assets/fonts/NotoSansMono-Regular.ttf',
      ]) {
        expect(
          File(fontAsset).existsSync(),
          isTrue,
          reason: 'Missing bundled OFL-1.1 font asset $fontAsset',
        );
        expect(
          pubspecText,
          contains(fontAsset),
          reason: 'pubspec.yaml must declare $fontAsset',
        );
      }
      final ciYml = File('.github/workflows/ci.yml').readAsStringSync();
      expect(
        ciYml,
        contains(
          'cmp -s web/flutter_service_worker.js build/web/flutter_service_worker.js',
        ),
      );
      expect(ciYml, contains('--no-web-resources-cdn'));

      final webDir = Directory('web');
      for (final entity in webDir.listSync(recursive: true)) {
        if (entity is! File) continue;
        final rel = entity.path.replaceAll('\\', '/');
        if (rel.endsWith('web-assets-manifest.json') ||
            rel.endsWith('package.json') ||
            rel.split('/').any((p) => p.startsWith('.'))) {
          continue;
        }
        final lower = latin1.decode(entity.readAsBytesSync()).toLowerCase();
        expect(
          lower,
          isNot(contains('gstatic.com')),
          reason: '$rel must not reference gstatic.com',
        );
        expect(
          lower,
          isNot(contains('googleapis.com')),
          reason: '$rel must not reference googleapis.com',
        );
      }
      expect(
        File('web/flutter_bootstrap.js').readAsStringSync(),
        contains('fontFallbackBaseUrl'),
      );
    });

    test('All 5 native platforms declare the s3nomi:// custom URI scheme', () {
      expect(
        File('android/app/src/main/AndroidManifest.xml').readAsStringSync(),
        contains('android:scheme="s3nomi"'),
      );
      expect(
        File('ios/Runner/Info.plist').readAsStringSync(),
        contains('<string>s3nomi</string>'),
      );
      expect(
        File('macos/Runner/Info.plist').readAsStringSync(),
        contains('<string>s3nomi</string>'),
      );
      expect(
        File('linux/runner/com.s3nomi.app.desktop').readAsStringSync(),
        contains('x-scheme-handler/s3nomi'),
      );
      expect(
        File('windows/runner/main.cpp').readAsStringSync(),
        contains(r'Software\\Classes\\s3nomi'),
      );
    });

    test('Production Nginx and Caddy upstream timeouts cover multi-GiB multipart finalization and sync commits', () {
      final nginxConf = File('deploy/nginx/s3nomi.conf').readAsStringSync();
      final caddyConf = File('deploy/caddy/Caddyfile').readAsStringSync();
      final setupMd = File('SETUP.md').readAsStringSync();

      // Parses `<directive> <N>s;?` occurrences (ignoring `#` comment lines) into
      // directive -> seconds so a stale hardcoded ceiling cannot hide in a comment.
      Map<String, int> parseTimeouts(String conf, List<String> directives) {
        final found = <String, int>{};
        for (final line in conf.split('\n')) {
          final trimmed = line.trim();
          if (trimmed.startsWith('#')) continue;
          for (final directive in directives) {
            final match = RegExp(
              '^${RegExp.escape(directive)}\\s+(\\d+)s;?\\s*\$',
            ).firstMatch(trimmed);
            if (match != null) found[directive] = int.parse(match.group(1)!);
          }
        }
        return found;
      }

      const kDataPlaneCeilingSeconds = 3600;
      const kFastConnectCeilingSeconds = 30;

      // 1. Nginx gateway server block: data-plane read/send ceilings must cover the
      //    client's scaled `CompleteMultipartUpload` / `x-s3nomi-sync: true` windows
      //    (`upload_timeout_for` scales to hours for multi-ten-GiB assemblies), while
      //    `proxy_connect_timeout` stays a fast-fail dial window.
      final nginxTimeouts = parseTimeouts(nginxConf, const [
        'proxy_read_timeout',
        'proxy_send_timeout',
        'proxy_connect_timeout',
      ]);
      expect(
        nginxTimeouts['proxy_read_timeout'],
        greaterThanOrEqualTo(kDataPlaneCeilingSeconds),
        reason:
            'Nginx proxy_read_timeout must be >= 3600s so multi-GiB '
            'CompleteMultipartUpload assembly never hits 504 Gateway Time-out',
      );
      expect(
        nginxTimeouts['proxy_send_timeout'],
        greaterThanOrEqualTo(kDataPlaneCeilingSeconds),
        reason: 'Nginx proxy_send_timeout must be >= 3600s to match proxy_read_timeout',
      );
      expect(
        nginxTimeouts['proxy_connect_timeout'],
        isNotNull,
        reason: 'Nginx must pin an explicit fast-fail proxy_connect_timeout',
      );
      expect(
        nginxTimeouts['proxy_connect_timeout']!,
        lessThanOrEqualTo(kFastConnectCeilingSeconds),
        reason: 'Nginx proxy_connect_timeout must stay a fast-fail dial window (<= 30s)',
      );

      // 2. Caddy reverse_proxy transport http: same data-plane ceiling parity.
      final caddyTimeouts = parseTimeouts(caddyConf, const [
        'read_timeout',
        'write_timeout',
        'response_header_timeout',
        'dial_timeout',
      ]);
      expect(
        caddyTimeouts['read_timeout'],
        greaterThanOrEqualTo(kDataPlaneCeilingSeconds),
        reason: 'Caddy read_timeout must match the Nginx proxy_read_timeout ceiling',
      );
      expect(
        caddyTimeouts['write_timeout'],
        greaterThanOrEqualTo(kDataPlaneCeilingSeconds),
        reason: 'Caddy write_timeout must match the Nginx proxy_send_timeout ceiling',
      );
      expect(
        caddyTimeouts['response_header_timeout'],
        greaterThanOrEqualTo(kDataPlaneCeilingSeconds),
        reason: 'Caddy response_header_timeout must cover decentralized Autonomi sync commits',
      );
      expect(
        caddyTimeouts['dial_timeout'],
        isNotNull,
        reason: 'Caddy must pin an explicit fast-fail dial_timeout',
      );
      expect(
        caddyTimeouts['dial_timeout']!,
        lessThanOrEqualTo(kFastConnectCeilingSeconds),
        reason: 'Caddy dial_timeout must stay a fast-fail dial window (<= 30s)',
      );

      // 3. Cross-config parity: both reference gateways advertise the same data-plane
      //    ceiling and neither retains the pre-32.4 `600s` response ceiling.
      expect(
        caddyTimeouts['read_timeout'],
        equals(nginxTimeouts['proxy_read_timeout']),
        reason: 'Nginx proxy_read_timeout and Caddy read_timeout must stay in parity',
      );
      expect(
        caddyTimeouts['write_timeout'],
        equals(nginxTimeouts['proxy_send_timeout']),
        reason: 'Nginx proxy_send_timeout and Caddy write_timeout must stay in parity',
      );
      for (final (label, conf) in <_NamedConf>[
        ('deploy/nginx/s3nomi.conf', nginxConf),
        ('deploy/caddy/Caddyfile', caddyConf),
      ]) {
        expect(
          RegExp(r'(^|\s)(read|send|write|response_header)_timeout\s+600s\b')
              .hasMatch(conf),
          isFalse,
          reason:
              '$label must not retain the pre-32.4 600s upstream response ceiling',
        );
      }

      // 4. SETUP.md documents the sizing rationale and the fixed-timeout CDN caveat.
      final setupLower = setupMd.toLowerCase();
      expect(
        setupLower,
        contains('3600s'),
        reason:
            'SETUP.md must document the 3600s reverse-proxy upstream ceiling',
      );
      expect(
        setupLower,
        contains('proxy_read_timeout'),
        reason: 'SETUP.md must name the Nginx timeout directives operators must not shrink',
      );
      expect(
        setupLower,
        contains('response_header_timeout'),
        reason: 'SETUP.md must name the Caddy timeout directives operators must not shrink',
      );
      expect(
        setupLower,
        contains('cdn'),
        reason: 'SETUP.md must document fixed-timeout CDN proxy caveats (e.g. 100s edge windows)',
      );
      expect(
        setupLower,
        contains('fast-mode'),
        reason: 'SETUP.md must recommend fast-mode spooling behind fixed-timeout CDNs',
      );
    });
  });

  group('Native Platform Packaging, Manifests & Cargokit Hygiene', () {
    test('Linux GTK & Windows Win32 runners, manifests, icons, Keychain, and Cargokit scripts use com.s3nomi.app and pass CMake configure', () async {
      final linuxCmake = File('linux/CMakeLists.txt').readAsStringSync();
      expect(linuxCmake, contains('set(BINARY_NAME "s3nomi_app")'));
      expect(linuxCmake, contains('set(APPLICATION_ID "com.s3nomi.app")'));
      expect(linuxCmake, isNot(contains('com.example')));
      expect(linuxCmake, isNot(contains('com.autonomi')));
      expect(
        linuxCmake,
        contains('install(FILES "runner/com.s3nomi.app.desktop"'),
      );
      expect(linuxCmake, contains('install(FILES "runner/com.s3nomi.app.png"'));

      final myAppCc = File('linux/runner/my_application.cc').readAsStringSync();
      expect(myAppCc, contains('gtk_window_set_title(window, "s3nomi");'));
      expect(
        myAppCc,
        isNot(contains('gtk_window_set_title(window, "s3nomi_app")')),
      );
      expect(myAppCc, contains('g_set_prgname(APPLICATION_ID);'));
      expect(myAppCc, contains('g_set_application_name("s3nomi");'));
      expect(
        myAppCc,
        contains('gtk_window_set_default_icon_name(APPLICATION_ID);'),
      );
      expect(myAppCc, contains('gtk_window_set_icon_from_file'));

      final linuxMainCc = File('linux/runner/main.cc').readAsStringSync();
      expect(linuxMainCc, contains('getenv("GDK_BACKEND")'));
      expect(linuxMainCc, contains('getenv("DISPLAY")'));
      expect(linuxMainCc, contains('IsSessionDefaultWaylandX11Backend'));
      expect(linuxMainCc, contains('"wayland,x11"'));
      expect(linuxMainCc, contains('"x11,wayland"'));
      expect(linuxMainCc, contains('"wayland"'));
      expect(linuxMainCc, contains('unsetenv("GDK_BACKEND")'));
      expect(linuxMainCc, contains('setenv("GDK_BACKEND", target_backend, 0)'));
      expect(linuxMainCc, contains('gdk_set_allowed_backends(target_backend)'));
      expect(linuxMainCc, isNot(contains('setenv("GDK_BACKEND", "x11", 1)')));
      expect(linuxMainCc, isNot(contains('gdk_set_allowed_backends("x11")')));

      final desktopFile = File('linux/runner/com.s3nomi.app.desktop');
      expect(desktopFile.existsSync(), isTrue);
      final desktopContent = desktopFile.readAsStringSync();
      expect(desktopContent, contains('[Desktop Entry]'));
      expect(desktopContent, contains('Type=Application'));
      expect(desktopContent, contains('Name=s3nomi'));
      expect(desktopContent, contains('Exec=s3nomi_app'));
      expect(desktopContent, contains('Icon=com.s3nomi.app'));
      expect(desktopContent, contains('StartupWMClass=com.s3nomi.app'));
      expect(desktopContent, contains('Terminal=false'));
      expect(desktopContent, isNot(contains('com.example')));
      expect(desktopContent, isNot(contains('com.autonomi')));

      if (Platform.isLinux) {
        final whichRes = Process.runSync('sh', <String>[
          '-c',
          'command -v desktop-file-validate',
        ]);
        if (whichRes.exitCode == 0) {
          final validateRes = Process.runSync('desktop-file-validate', <String>[
            desktopFile.path,
          ]);
          expect(
            validateRes.exitCode,
            equals(0),
            reason:
                'desktop-file-validate rejected com.s3nomi.app.desktop:\n${validateRes.stdout}\n${validateRes.stderr}',
          );
        }
      }

      final iconFile = File('linux/runner/com.s3nomi.app.png');
      expect(iconFile.existsSync(), isTrue);
      final iconBytes = iconFile.readAsBytesSync();
      expect(iconBytes.length, greaterThan(1024));
      expect(
        iconBytes.sublist(0, 8),
        equals(<int>[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
      );

      final runnerRc = File('windows/runner/Runner.rc').readAsStringSync();
      expect(runnerRc, isNot(contains('com.example')));
      expect(runnerRc, isNot(contains('Autonomi')));
      expect(runnerRc, contains('VALUE "CompanyName", "s3nomi" "\\0"'));
      expect(
        runnerRc,
        contains(
          'VALUE "FileDescription", "s3nomi Zero-Knowledge Client" "\\0"',
        ),
      );
      expect(
        runnerRc,
        contains(
          'VALUE "LegalCopyright", "Copyright (C) 2026 s3nomi Contributors. All rights reserved." "\\0"',
        ),
      );
      expect(runnerRc, contains('VALUE "ProductName", "s3nomi" "\\0"'));
      expect(
        runnerRc,
        contains('VALUE "OriginalFilename", "s3nomi_app.exe" "\\0"'),
      );
      expect(runnerRc, isNot(contains('VALUE "ProductName", "s3nomi_app"')));
      expect(
        runnerRc,
        isNot(contains('VALUE "FileDescription", "s3nomi_app"')),
      );

      final winMain = File('windows/runner/main.cpp').readAsStringSync();
      expect(winMain, contains('window.Create(L"s3nomi", origin, size)'));
      expect(winMain, isNot(contains('window.Create(L"s3nomi_app"')));

      final win32Window = File('windows/runner/win32_window.cpp')
          .readAsStringSync();
      expect(win32Window, contains('case WM_SETTINGCHANGE:'));
      expect(win32Window, contains('L"ImmersiveColorSet"'));
      expect(win32Window, contains('UpdateTheme(hwnd);'));

      final manifest = File('windows/runner/runner.exe.manifest')
          .readAsStringSync();
      expect(manifest, contains('>PerMonitorV2</dpiAwareness>'));
      expect(manifest, contains('>true</longPathAware>'));
      expect(manifest, contains('>UTF-8</activeCodePage>'));

      final cliManifestFile = File('rust/s3nomi_cli/s3nomi-cli.exe.manifest');
      expect(cliManifestFile.existsSync(), isTrue);
      final cliManifest = cliManifestFile.readAsStringSync();
      expect(cliManifest, contains('<longPathAware'));
      expect(cliManifest, contains('UTF-8'));

      final icoFile = File('windows/runner/resources/app_icon.ico');
      expect(icoFile.existsSync(), isTrue);
      expect(
        icoFile.readAsBytesSync().sublist(0, 4),
        equals(<int>[0x00, 0x00, 0x01, 0x00]),
      );

      for (final dirName in <String>['linux', 'windows']) {
        for (final entity in Directory(
          dirName,
        ).listSync(recursive: true, followLinks: false)) {
          if (entity is File &&
              !entity.path.contains('/ephemeral/') &&
              (entity.path.endsWith('.cmake') ||
                  entity.path.endsWith('CMakeLists.txt') ||
                  entity.path.endsWith('.cc') ||
                  entity.path.endsWith('.cpp') ||
                  entity.path.endsWith('.h') ||
                  entity.path.endsWith('.rc') ||
                  entity.path.endsWith('.manifest') ||
                  entity.path.endsWith('.desktop'))) {
            final src = entity.readAsStringSync();
            expect(
              src,
              isNot(contains('com.example')),
              reason:
                  'Found forbidden com.example identifier in ${entity.path}',
            );
            expect(
              src,
              isNot(contains('com.autonomi')),
              reason:
                  'Found third-party com.autonomi identifier in ${entity.path}',
            );
          }
        }
      }

      final platformIoSrc = File('lib/src/utils/platform_io_io.dart')
          .readAsStringSync();
      expect(platformIoSrc, contains('if (!Platform.isWindows)'));
      final webTestServersSrc = File('test_driver/web_test_servers.dart')
          .readAsStringSync();
      expect(webTestServersSrc, contains('if (!Platform.isWindows)'));

      expect(File('rust/src/api/client/keychain.rs').existsSync(), isFalse);
      expect(
        File('lib/src/rust/api/client/keychain.dart').existsSync(),
        isFalse,
      );
      expect(File('lib/src/utils/keychain_bridge.dart').existsSync(), isFalse);

      final licenseMit = File('LICENSE-MIT').readAsStringSync();
      expect(licenseMit, contains('Copyright (c) 2026 s3nomi Contributors'));
      expect(licenseMit, isNot(contains('Autonomi')));

      final securityMd = File('SECURITY.md').readAsStringSync();
      expect(securityMd, isNot(contains('autonomi.com')));

      final winPluginCmake = File('rust_builder/windows/CMakeLists.txt')
          .readAsStringSync();
      final linuxPluginCmake = File('rust_builder/linux/CMakeLists.txt')
          .readAsStringSync();
      expect(winPluginCmake, contains('S3NOMI_RUST_MANIFEST_DIR'));
      expect(winPluginCmake, contains('file(REAL_PATH'));
      expect(linuxPluginCmake, contains('S3NOMI_RUST_MANIFEST_DIR'));
      expect(linuxPluginCmake, contains('file(REAL_PATH'));

      final cargokitCmake = File('rust_builder/cargokit/cmake/cargokit.cmake')
          .readAsStringSync();
      expect(
        cargokitCmake,
        contains(r'file(REAL_PATH "${cargokit_cmake_root}"'),
      );
      expect(cargokitCmake, contains('RESULT_VARIABLE _cargokit_ps_res'));
      expect(cargokitCmake, contains(r'if (IS_ABSOLUTE "${manifest_dir}")'));
      expect(
        cargokitCmake,
        contains('set(CARGOKIT_TARGET_PLATFORM "windows-arm64")'),
      );
      expect(
        cargokitCmake,
        contains('set(CARGOKIT_TARGET_PLATFORM "linux-arm64")'),
      );
      expect(
        cargokitCmake,
        contains('set(CARGOKIT_TARGET_PLATFORM "linux-x64")'),
      );

      final resolvePs1 = File(
        'rust_builder/cargokit/cmake/resolve_symlinks.ps1',
      ).readAsStringSync();
      expect(resolvePs1, contains(r'-LiteralPath $realPath -Force'));
      expect(resolvePs1, contains("Properties['LinkTarget']"));
      expect(resolvePs1, contains("Properties['Target']"));
      expect(resolvePs1, contains('IsPathRooted'));

      final runCmd = File('rust_builder/cargokit/run_build_tool.cmd')
          .readAsStringSync();
      expect(runCmd, contains('if "%FLUTTER_ROOT%"==""'));
      expect(runCmd, contains('mkdir ".dart_tool"'));
      expect(runCmd, contains("path: '!BUILD_TOOL_PKG_DIR_YAML!'"));
      expect(
        'if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!'.allMatches(runCmd).length,
        greaterThanOrEqualTo(4),
      );

      if (Platform.isLinux) {
        final cmakeWhich = Process.runSync('sh', <String>[
          '-c',
          'command -v cmake',
        ]);
        if (cmakeWhich.exitCode == 0) {
          final probeDir = Directory.systemTemp.createTempSync(
            's3nomi_cargokit_cmake_probe_',
          );
          addTearDown(() {
            if (probeDir.existsSync()) {
              probeDir.deleteSync(recursive: true);
            }
          });
          final srcDir = Directory('${probeDir.path}/src')..createSync();
          final buildDir = Directory('${probeDir.path}/build')..createSync();
          final repoRoot = Directory.current.path.replaceAll('\\', '/');
          File('${srcDir.path}/CMakeLists.txt').writeAsStringSync('''
cmake_minimum_required(VERSION 3.14)
project(cargokit_probe LANGUAGES NONE)
set(BINARY_NAME "probe_bin")
include("$repoRoot/rust_builder/cargokit/cmake/cargokit.cmake")
apply_cargokit(probe_plugin "$repoRoot/rust" rust_lib_s3nomi_app "")
''');
          final cfgRes = await Process.run('cmake', <String>[
            '-S',
            srcDir.path,
            '-B',
            buildDir.path,
          ]);
          expect(
            cfgRes.exitCode,
            equals(0),
            reason:
                'Standalone CMake configure failed:\n${cfgRes.stdout}\n${cfgRes.stderr}',
          );
          final generatedFiles = buildDir
              .listSync(recursive: true)
              .whereType<File>()
              .where(
                (f) =>
                    f.path.endsWith('build.make') ||
                    f.path.endsWith('build.ninja'),
              )
              .toList();
          expect(generatedFiles, isNotEmpty);
          final combinedRules = generatedFiles
              .map((f) => f.readAsStringSync())
              .join('\n');
          expect(combinedRules, contains('CARGOKIT_TARGET_PLATFORM=linux-'));
          expect(
            combinedRules,
            isNot(contains('CARGOKIT_TARGET_PLATFORM=windows-x64')),
          );
          expect(
            combinedRules,
            contains('CARGOKIT_MANIFEST_DIR=$repoRoot/rust'),
          );
          expect(
            combinedRules,
            isNot(contains('${srcDir.path}/$repoRoot/rust')),
          );
        }
      }
    });

    test('macOS, iOS, and Android manifests, entitlements, Xcode/Gradle configs, and native bridges use com.s3nomi.app', () {
      final releaseEnt = File('macos/Runner/Release.entitlements')
          .readAsStringSync();
      final debugEnt = File('macos/Runner/DebugProfile.entitlements')
          .readAsStringSync();
      for (final ent in <String>[releaseEnt, debugEnt]) {
        expect(ent, contains('<key>com.apple.security.app-sandbox</key>'));
        expect(ent, contains('<key>com.apple.security.network.client</key>'));
        expect(
          ent,
          contains('<key>com.apple.security.files.downloads.read-write</key>'),
        );
        expect(
          ent,
          contains(
            '<key>com.apple.security.files.user-selected.read-write</key>',
          ),
        );
      }
      expect(releaseEnt, isNot(contains('com.apple.security.cs.allow-jit')));
      expect(releaseEnt, isNot(contains('com.apple.security.network.server')));
      for (final ent in <String>[releaseEnt, debugEnt]) {
        expect(
          ent,
          isNot(contains('com.apple.security.cs.disable-library-validation')),
        );
        expect(
          ent,
          isNot(
            contains('com.apple.security.cs.allow-dyld-environment-variables'),
          ),
        );
      }
      expect(debugEnt, contains('<key>com.apple.security.cs.allow-jit</key>'));
      expect(
        debugEnt,
        contains('<key>com.apple.security.network.server</key>'),
      );

      final appInfo = File('macos/Runner/Configs/AppInfo.xcconfig')
          .readAsStringSync();
      expect(appInfo, contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app'));
      expect(appInfo, contains('s3nomi Contributors'));
      expect(appInfo, isNot(contains('com.example')));
      expect(appInfo, isNot(contains('com.autonomi')));
      expect(appInfo, isNot(contains('s3nomiApp')));

      final macPbx = File('macos/Runner.xcodeproj/project.pbxproj')
          .readAsStringSync();
      final iosPbx = File('ios/Runner.xcodeproj/project.pbxproj')
          .readAsStringSync();
      expect(
        macPbx,
        contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app.RunnerTests;'),
      );
      expect(macPbx, contains('ORGANIZATIONNAME = "s3nomi";'));
      expect(macPbx, isNot(contains('ORGANIZATIONNAME = "Autonomi"')));
      expect(macPbx, isNot(contains('s3nomiApp')));
      expect(iosPbx, contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app;'));
      expect(
        iosPbx,
        contains('PRODUCT_BUNDLE_IDENTIFIER = com.s3nomi.app.RunnerTests;'),
      );
      expect(iosPbx, contains('ORGANIZATIONNAME = "s3nomi";'));
      expect(iosPbx, isNot(contains('ORGANIZATIONNAME = "Autonomi"')));
      expect(iosPbx, isNot(contains('s3nomiApp')));
      expect(macPbx, contains('PrivacyInfo.xcprivacy in Resources'));
      expect(iosPbx, contains('PrivacyInfo.xcprivacy in Resources'));
      expect(macPbx, isNot(contains('S3nomiKeychainHandler.swift')));
      expect(iosPbx, isNot(contains('S3nomiKeychainHandler.swift')));

      final iosPlist = File('ios/Runner/Info.plist').readAsStringSync();
      final macPlist = File('macos/Runner/Info.plist').readAsStringSync();
      expect(iosPlist, contains('<string>s3nomi</string>'));
      expect(macPlist, contains('<string>s3nomi</string>'));
      expect(
        RegExp(r'<key>ITSAppUsesNonExemptEncryption</key>\s*<true/>')
            .hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>ITSAppUsesNonExemptEncryption</key>\s*<true/>')
            .hasMatch(macPlist),
        isTrue,
      );
      expect(iosPlist, isNot(contains('ITSEncryptionExportComplianceCode')));
      expect(macPlist, isNot(contains('ITSEncryptionExportComplianceCode')));
      expect(
        RegExp(r'<key>UIFileSharingEnabled</key>\s*<false/>')
            .hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>LSSupportsOpeningDocumentsInPlace</key>\s*<false/>')
            .hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>NSAllowsArbitraryLoads</key>\s*<false/>')
            .hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>NSAllowsLocalNetworking</key>\s*<true/>')
            .hasMatch(iosPlist),
        isTrue,
      );
      expect(
        RegExp(r'<key>NSAllowsLocalNetworking</key>\s*<true/>')
            .hasMatch(macPlist),
        isTrue,
      );

      for (final privacyPath in <String>[
        'ios/Runner/PrivacyInfo.xcprivacy',
        'macos/Runner/PrivacyInfo.xcprivacy',
      ]) {
        final privacy = File(privacyPath).readAsStringSync();
        expect(
          RegExp(r'<key>NSPrivacyTracking</key>\s*<false/>').hasMatch(privacy),
          isTrue,
        );
        expect(privacy, contains('NSPrivacyAccessedAPICategoryFileTimestamp'));
        expect(privacy, contains('C617.1'));
        expect(privacy, contains('NSPrivacyAccessedAPICategorySystemBootTime'));
        expect(privacy, contains('35F9.1'));
        expect(privacy, contains('NSPrivacyAccessedAPICategoryUserDefaults'));
        expect(privacy, contains('CA92.1'));
        expect(
          privacy,
          isNot(
            contains(
              '<string>NSPrivacyAccessedAPICategorySystemBootTime</key>',
            ),
          ),
        );
        expect(
          '<string>'.allMatches(privacy).length,
          equals('</string>'.allMatches(privacy).length),
        );
        expect(
          '<key>'.allMatches(privacy).length,
          equals('</key>'.allMatches(privacy).length),
        );
      }

      final macPodspec = File('rust_builder/macos/rust_lib_s3nomi_app.podspec')
          .readAsStringSync();
      final iosPodspec = File('rust_builder/ios/rust_lib_s3nomi_app.podspec')
          .readAsStringSync();
      expect(macPodspec, contains("s.platform = :osx, '12.0'"));
      expect(iosPodspec, contains("s.platform = :ios, '15.0'"));
      expect(File('rust_builder/cargokit/LICENSE').existsSync(), isTrue);
      for (final podspec in <String>[macPodspec, iosPodspec]) {
        expect(
          podspec,
          contains("s.license          = { :file => '../cargokit/LICENSE' }"),
        );
        expect(podspec, isNot(contains('example.com')));
        expect(podspec, isNot(contains('autonomi.com')));
        expect(podspec, isNot(contains('Your Company')));
        expect('s.pod_target_xcconfig'.allMatches(podspec).length, equals(1));
      }

      final buildPodSh = File('rust_builder/cargokit/build_pod.sh')
          .readAsStringSync();
      expect(
        RegExp(r'^\s*env\s*$', multiLine: true).hasMatch(buildPodSh),
        isFalse,
      );
      expect(buildPodSh, contains('MACOSX_DEPLOYMENT_TARGET'));
      expect(buildPodSh, contains('IPHONEOS_DEPLOYMENT_TARGET'));
      expect(
        Process.runSync('sh', <String>[
          '-n',
          'rust_builder/cargokit/build_pod.sh',
        ]).exitCode,
        equals(0),
      );

      final builderDart = File(
        'rust_builder/cargokit/build_tool/lib/src/builder.dart',
      ).readAsStringSync();
      expect(builderDart, contains('_buildDarwinEnv'));
      expect(builderDart, contains('MACOSX_DEPLOYMENT_TARGET'));
      expect(builderDart, contains('IPHONEOS_DEPLOYMENT_TARGET'));

      // Android Manifest, Network Security, Backup, Gradle & AGP 9
      final androidManifest = File('android/app/src/main/AndroidManifest.xml')
          .readAsStringSync();
      expect(
        androidManifest,
        contains('<uses-permission android:name="android.permission.INTERNET"'),
      );
      expect(androidManifest, contains('android:allowBackup="false"'));
      expect(androidManifest, contains('android:fullBackupContent="false"'));
      expect(
        androidManifest,
        contains('android:dataExtractionRules="@xml/data_extraction_rules"'),
      );
      expect(
        androidManifest,
        contains(
          'android:networkSecurityConfig="@xml/network_security_config"',
        ),
      );
      expect(androidManifest, contains('android:label="s3nomi"'));
      expect(
        androidManifest,
        contains('android.intent.action.OPEN_DOCUMENT_TREE'),
      );
      expect(
        androidManifest,
        contains('android.intent.action.CREATE_DOCUMENT'),
      );

      final netSec = File(
        'android/app/src/main/res/xml/network_security_config.xml',
      ).readAsStringSync();
      expect(netSec, contains('cleartextTrafficPermitted="false"'));
      expect(
        netSec,
        contains('<domain includeSubdomains="false">127.0.0.1</domain>'),
      );
      expect(
        netSec,
        contains('<domain includeSubdomains="false">localhost</domain>'),
      );

      final extractionRules = File(
        'android/app/src/main/res/xml/data_extraction_rules.xml',
      ).readAsStringSync();
      expect(extractionRules, contains('<cloud-backup>'));
      expect(extractionRules, contains('<device-transfer>'));

      final gradleKts = File('android/app/build.gradle.kts').readAsStringSync();
      expect(gradleKts, contains('namespace = "com.s3nomi.app"'));
      expect(gradleKts, contains('applicationId = "com.s3nomi.app"'));
      expect(gradleKts, contains('S3NOMI_ANDROID_KEYSTORE_PATH'));
      expect(gradleKts, contains('S3NOMI_REQUIRE_RELEASE_KEYSTORE'));
      expect(gradleKts, contains('signingConfigs.getByName("release")'));
      expect(gradleKts, contains('proguard-rules.pro'));
      expect(
        RegExp(r'v[34]SigningEnabled\s*=?\s*false').hasMatch(gradleKts),
        isFalse,
        reason: 'Android APK v3/v4 signing must never be disabled in build.gradle.kts',
      );
      expect(File('android/app/proguard-rules.pro').existsSync(), isTrue);
      expect(File('android/key.properties.example').existsSync(), isTrue);
      expect(
        Directory('android/app/src/main/kotlin/com/example').existsSync(),
        isFalse,
      );
      expect(
        Directory('android/app/src/main/kotlin/com/autonomi').existsSync(),
        isFalse,
      );

      for (final dirName in <String>['macos', 'ios', 'android']) {
        for (final entity in Directory(
          dirName,
        ).listSync(recursive: true, followLinks: false)) {
          if (entity is File &&
              (entity.path.endsWith('.plist') ||
                  entity.path.endsWith('.entitlements') ||
                  entity.path.endsWith('.xcconfig') ||
                  entity.path.endsWith('.pbxproj') ||
                  entity.path.endsWith('.swift') ||
                  entity.path.endsWith('.xcprivacy') ||
                  entity.path.endsWith('.kt') ||
                  entity.path.endsWith('.kts') ||
                  entity.path.endsWith('.xml') ||
                  entity.path.endsWith('.pro'))) {
            final src = entity.readAsStringSync();
            expect(
              src,
              isNot(contains('com.example')),
              reason:
                  'Found forbidden com.example identifier in ${entity.path}',
            );
            expect(
              src,
              isNot(contains('com.autonomi')),
              reason:
                  'Found third-party com.autonomi identifier in ${entity.path}',
            );
          }
        }
      }

      final rustBuilderGradle = File('rust_builder/android/build.gradle')
          .readAsStringSync();
      expect(rustBuilderGradle, contains('minSdkVersion 24'));
      expect(rustBuilderGradle, contains('JavaVersion.VERSION_17'));
      final cargokitPlugin = File('rust_builder/cargokit/gradle/plugin.gradle')
          .readAsStringSync();
      expect(cargokitPlugin, isNot(contains('compileSdkVersion.substring(8)')));
    });
  });

  group('Module Boundaries, Bridges, DRM Surface & Security Documentation Hygiene', () {
    test('Web interop, storage/keychain bridges, and test/support ownership preserve modular boundaries', () {
      final libDartFiles = Directory('lib')
          .listSync(recursive: true, followLinks: false)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(libDartFiles, isNotEmpty);

      for (final file in libDartFiles) {
        final src = file.readAsStringSync();
        expect(
          src,
          isNot(contains('debugVerifyWebFileSystemAccessMocks')),
          reason:
              '${file.path} must not ship test-only FSA mock verifiers in lib/',
        );
        expect(
          src,
          isNot(contains('dart:js_interop_unsafe')),
          reason:
              '${file.path} must use typed dart:js_interop extension types instead of js_interop_unsafe',
        );
      }

      final modelsSrc = File('lib/src/models/web_transfer_models.dart')
          .readAsStringSync();
      for (final dto in <String>[
        'class WebDownloadObserver',
        'class WebFolderFileEntry',
        'class WebFolderDownloadResult',
        'class WebUploadFileSliceSource',
        'class WebPickedDirectoryForUpload',
      ]) {
        expect(modelsSrc, contains(dto));
        expect(
          File('lib/src/utils/platform_io_io.dart').readAsStringSync(),
          isNot(contains(dto)),
        );
        expect(
          File('lib/src/utils/platform_io_web.dart').readAsStringSync(),
          isNot(contains(dto)),
        );
      }

      expect(
        File('lib/src/utils/platform_io_web.dart').readAsLinesSync().length,
        lessThanOrEqualTo(15),
      );
      for (final requiredPath in <String>[
        'lib/src/utils/web/fsa_dom_types.dart',
        'lib/src/utils/web/web_file_pickers.dart',
        'lib/src/utils/web/web_lifecycle.dart',
        'lib/src/utils/web/web_stream_downloads.dart',
        'lib/src/utils/web/web_staging_fs.dart',
        'test/support/s3_mock_engine.dart',
        'test/support/s3_mock_server.dart',
        'test/support/s3_wire_contract_suite.dart',
        'test/support/async_pump.dart',
        'test/support/s3nomi_fixture.dart',
        'test/support/web_fsa_mock_verifier.dart',
        'test/support/web_fsa_mock_verifier_io.dart',
        'test/support/web_fsa_mock_verifier_web.dart',
      ]) {
        expect(
          File(requiredPath).existsSync(),
          isTrue,
          reason: 'Missing canonical module $requiredPath',
        );
      }

      expect(modelsSrc, contains('kWebStreamChunkBytes'));
      expect(modelsSrc, contains('kMaxWebBlobDownloadBytes'));

      final pickersSrc = File('lib/src/utils/web/web_file_pickers.dart')
          .readAsStringSync();
      expect(
        pickersSrc,
        contains("input.removeEventListener('change', onChangeJs)"),
      );
      expect(
        pickersSrc,
        contains("input.removeEventListener('cancel', onCancelJs)"),
      );
      expect(
        pickersSrc,
        contains("jsWindowRemoveEventListener('focus', onWindowFocusJs)"),
      );

      // Verify test/test_helpers/ never imports upward from ../../integration_test/
      for (final entity in Directory('test/test_helpers').listSync()) {
        if (entity is! File || !entity.path.endsWith('.dart')) continue;
        expect(
          entity.readAsStringSync(),
          isNot(contains('integration_test/')),
          reason:
              '${entity.path} must re-export from ../support/ rather than ../../integration_test/',
        );
      }

      // Verify storage bridges & all 3 Web download sinks delegate streaming chunk pumps to pumpStreamingDownloadToSink
      for (final bridgePath in <String>[
        'lib/src/utils/android_saf_bridge.dart',
        'lib/src/utils/apple_storage_bridge.dart',
      ]) {
        final src = File(bridgePath).readAsStringSync();
        expect(src, contains('pumpStreamingDownloadToSink('));
        expect(src, isNot(contains('readNextStreamingDownloadChunk')));
      }
      final webDownloadsSrc = File(
        'lib/src/utils/web/web_stream_downloads.dart',
      ).readAsStringSync();
      expect(webDownloadsSrc, contains('pumpStreamingDownloadToSink('));

      // Verify Apple storage bridges & Android ActivityResultContracts/SAF boundaries (pre-33.1 keychain scrubbers removed in 45.1)
      expect(
        File('ios/Runner/S3nomiKeychainHandler.swift').existsSync(),
        isFalse,
      );
      expect(
        File(
          'android/app/src/main/kotlin/com/s3nomi/app/AndroidKeystoreHandler.kt',
        ).existsSync(),
        isFalse,
      );

      final iosAppDelegate = File('ios/Runner/AppDelegate.swift')
          .readAsStringSync();
      expect(iosAppDelegate, contains('com.s3nomi.app/apple_storage'));
      expect(iosAppDelegate, contains('UIDocumentPickerViewController'));
      expect(iosAppDelegate, contains('startAccessingSecurityScopedResource'));
      expect(iosAppDelegate, contains('stopAccessingSecurityScopedResource'));

      final macWindow = File('macos/Runner/MainFlutterWindow.swift')
          .readAsStringSync();
      expect(macWindow, contains('com.s3nomi.app/apple_storage'));
      expect(macWindow, contains('resolvingSymlinksInPath'));
      expect(macWindow, contains('ioQueue.async'));
      expect(macWindow, contains('DispatchQueue.main.async'));

      for (final (darwinRunner, src) in <(String, String)>[
        ('ios/Runner/AppDelegate.swift', iosAppDelegate),
        ('macos/Runner/MainFlutterWindow.swift', macWindow),
      ]) {
        expect(
          src,
          isNot(contains('S3nomiKeychainHandler')),
          reason: darwinRunner,
        );
        for (final secCall in <String>[
          'SecItemCopyMatching',
          'SecItemAdd',
          'SecItemUpdate',
          'SecItemDelete',
        ]) {
          expect(
            src,
            isNot(contains(secCall)),
            reason:
                '$darwinRunner must not contain Security.framework keychain call $secCall',
          );
        }
      }

      final mainActivitySrc = File(
        'android/app/src/main/kotlin/com/s3nomi/app/MainActivity.kt',
      ).readAsStringSync();
      expect(mainActivitySrc, contains('package com.s3nomi.app'));
      expect(mainActivitySrc, contains('com.s3nomi.app/storage'));
      expect(mainActivitySrc, contains('FlutterFragmentActivity'));
      expect(
        mainActivitySrc,
        contains('ActivityResultContracts.StartActivityForResult'),
      );
      expect(mainActivitySrc, contains('registerForActivityResult'));
      expect(mainActivitySrc, contains('Intent.ACTION_CREATE_DOCUMENT'));
      expect(mainActivitySrc, contains('Intent.ACTION_OPEN_DOCUMENT_TREE'));
      expect(mainActivitySrc, isNot(contains('startActivityForResult')));
      expect(mainActivitySrc, isNot(contains('onActivityResult')));
      expect(mainActivitySrc, isNot(contains('DEPRECATION')));
      expect(mainActivitySrc, isNot(contains('AndroidKeystoreHandler')));

      final safHandlerSrc = File(
        'android/app/src/main/kotlin/com/s3nomi/app/SafStorageHandler.kt',
      ).readAsStringSync();
      expect(safHandlerSrc, contains('package com.s3nomi.app'));
      expect(safHandlerSrc, contains('directoryCache'));
      expect(safHandlerSrc, contains('queryDirectoryChildrenByName'));
      expect(safHandlerSrc, contains('putIfAbsent'));

      // Verify headless --s3nomi-self-test runners and non-stub native test suites (41.2)
      final linuxMainSelfTestSrc = File('linux/runner/main.cc')
          .readAsStringSync();
      expect(linuxMainSelfTestSrc, contains('--s3nomi-self-test'));
      expect(linuxMainSelfTestSrc, contains('dlopen('));
      expect(linuxMainSelfTestSrc, contains('dlsym('));
      expect(linuxMainSelfTestSrc, contains('frb_get_rust_content_hash'));
      expect(linuxMainSelfTestSrc, contains('librust_lib_s3nomi_app.so'));
      expect(linuxMainSelfTestSrc, contains('O_NONBLOCK'));
      expect(linuxMainSelfTestSrc, contains('EINTR'));

      final winMainSelfTestSrc = File('windows/runner/main.cpp')
          .readAsStringSync();
      expect(winMainSelfTestSrc, contains('--s3nomi-self-test'));
      expect(winMainSelfTestSrc, contains('SetDllDirectoryW'));
      expect(winMainSelfTestSrc, contains('SetDefaultDllDirectories'));
      expect(
        winMainSelfTestSrc,
        contains('LOAD_LIBRARY_SEARCH_APPLICATION_DIR'),
      );
      expect(
        winMainSelfTestSrc,
        contains('PROCESS_MITIGATION_IMAGE_LOAD_POLICY'),
      );
      expect(winMainSelfTestSrc, isNot(contains('MicrosoftSignedOnly')));
      expect(winMainSelfTestSrc, contains('GetProcessMitigationPolicy'));
      expect(winMainSelfTestSrc, contains('FILE_FLAG_OPEN_REPARSE_POINT'));
      expect(winMainSelfTestSrc, contains('WinVerifyTrust'));
      expect(winMainSelfTestSrc, contains('s3nomi_verify_detached_lib_handle'));
      expect(
        winMainSelfTestSrc,
        contains(
          'LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32',
        ),
      );
      expect(winMainSelfTestSrc, contains('LoadLibraryExW('));
      expect(winMainSelfTestSrc, contains('GetProcAddress('));
      expect(winMainSelfTestSrc, contains('frb_get_rust_content_hash'));
      expect(winMainSelfTestSrc, contains('rust_lib_s3nomi_app.dll'));
      expect(winMainSelfTestSrc, contains('mitigations=ok'));

      for (final (runnerTestsPath, moduleImport) in <(String, String)>[
        ('ios/RunnerTests/RunnerTests.swift', '@testable import Runner'),
        ('macos/RunnerTests/RunnerTests.swift', '@testable import s3nomi_app'),
      ]) {
        final swiftTestSrc = File(runnerTestsPath).readAsStringSync();
        expect(swiftTestSrc, contains('XCTestCase'));
        expect(swiftTestSrc, contains(moduleImport));
        expect(swiftTestSrc, isNot(contains('S3nomiKeychainHandler')));
        expect(swiftTestSrc, isNot(contains('FakeKeychainStore')));
        expect(swiftTestSrc, contains('resolvingSymlinksInPath'));
        expect(swiftTestSrc, contains('func test'));
        expect(swiftTestSrc, isNot(contains('func testExample()')));
      }

      final winCmakeSrc = File('windows/runner/CMakeLists.txt')
          .readAsStringSync();
      expect(winCmakeSrc, contains('"shell32.lib"'));
      expect(winCmakeSrc, contains('"wintrust.lib"'));

      final iosPbxSelfTest = File('ios/Runner.xcodeproj/project.pbxproj')
          .readAsStringSync();
      final macPbxSelfTest = File('macos/Runner.xcodeproj/project.pbxproj')
          .readAsStringSync();
      expect(
        iosPbxSelfTest.indexOf('baseConfigurationReference'),
        greaterThan(-1),
      );
      expect(iosPbxSelfTest, contains('ENABLE_TESTABILITY = YES;'));
      expect(macPbxSelfTest, contains('Flutter-Debug.xcconfig'));
      expect(macPbxSelfTest, contains('ENABLE_TESTABILITY = YES;'));

      final androidBuildGradle = File('android/app/build.gradle.kts')
          .readAsStringSync();
      expect(androidBuildGradle, contains('isReturnDefaultValues = true'));
      expect(androidBuildGradle, contains('junit:junit'));
      expect(androidBuildGradle, isNot(contains('mockito')));

      final safUnitTestSrc = File(
        'android/app/src/test/kotlin/com/s3nomi/app/SafStorageHandlerTest.kt',
      ).readAsStringSync();
      expect(safUnitTestSrc, contains('@Test'));
      expect(safUnitTestSrc, contains('SafStorageHandler'));
      expect(safUnitTestSrc, isNot(contains('org.mockito')));
      expect(
        File(
          'android/app/src/test/kotlin/com/s3nomi/app/AndroidKeystoreHandlerTest.kt',
        ).existsSync(),
        isFalse,
      );
    });

    test('Legacy template shims, SQLite docs, removed FFI/offline-sandbox APIs, and retired client-side DRM vault artifacts are absent', () {
      expect(File('rust/src/api/simple.rs').existsSync(), isFalse);
      expect(File('lib/src/rust/api/simple.dart').existsSync(), isFalse);
      expect(File('lib/src/models/app_state.dart').existsSync(), isFalse);

      // Client-side DRM Code Vault & font rasterizer removed on main (28.3 & 29.10)
      for (final removedPath in <String>[
        'rust/assets',
        'rust/src/drm',
        'rust/src/api/drm.rs',
        'lib/src/rust/api/drm.dart',
        'lib/src/views/secure_code_view.dart',
        'lib/src/views/secure_code',
        'test/drm_engine_ffi_test.dart',
        'test/secure_code_widget_test.dart',
        'test/secure_code_modular_engine_test.dart',
      ]) {
        expect(
          FileSystemEntity.typeSync(removedPath, followLinks: false),
          equals(FileSystemEntityType.notFound),
          reason: '$removedPath must remain removed from main (28.3 / 29.10)',
        );
      }

      for (final docPath in ['AGENT.md', 'README.md', 'SETUP.md']) {
        final content = File(docPath).readAsStringSync();
        expect(
          content.toLowerCase(),
          isNot(contains('sqlite')),
          reason: '$docPath must not reference SQLite',
        );
        expect(content, isNot(contains('.sqlx')), reason: docPath);
        expect(content, isNot(contains('migrations/')), reason: docPath);
        expect(content, isNot(contains('init_db.sh')), reason: docPath);
      }

      final frbGeneratedDart = File('lib/src/rust/frb_generated.dart')
          .readAsStringSync();
      expect(frbGeneratedDart, isNot(contains('api/drm.dart')));
      expect(frbGeneratedDart, isNot(contains('crateApiDrm')));
      expect(frbGeneratedDart, isNot(contains('VaultFileInfo')));

      final clientFfiSource = File('lib/src/rust/api/client.dart')
          .readAsStringSync();
      expect(clientFfiSource, isNot(contains('putObjectSync')));
      expect(clientFfiSource, isNot(contains('createObjectFromPayload')));
      expect(clientFfiSource, isNot(contains('autofillTestCredentials')));

      final widgetKeysSource = File('lib/src/constants/widget_keys.dart')
          .readAsStringSync();
      expect(widgetKeysSource, isNot(contains('btn_offline_demo')));
      expect(widgetKeysSource, isNot(contains('navCodeVault')));
      expect(widgetKeysSource, isNot(contains('menuItemPreviewFile')));
      expect(widgetKeysSource, isNot(contains('drmDumbCanvas')));
      expect(widgetKeysSource, isNot(contains('drmViewportSemantics')));

      final connectionDir = Directory('lib/src/views/connection');
      expect(connectionDir.existsSync(), isTrue);
      final connectionFiles = connectionDir
          .listSync(recursive: true, followLinks: false)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(connectionFiles.length, greaterThanOrEqualTo(5));
      for (final file in <File>[
        File('lib/src/views/connection_view.dart'),
        ...connectionFiles,
      ]) {
        final connSrc = file.readAsStringSync();
        expect(
          connSrc,
          isNot(contains('btn_offline_demo')),
          reason: '${file.path} must not expose offline demo sandbox controls',
        );
        expect(
          connSrc,
          isNot(contains('autofillTestCredentials')),
          reason: '${file.path} must not call autofillTestCredentials',
        );
      }

      final folderModelsSource = File(
        'lib/src/models/folder_transfer_models.dart',
      ).readAsStringSync();
      expect(folderModelsSource, contains('final Uint8List? derivedKey'));
      expect(folderModelsSource, isNot(contains('passphrase')));

      final uploadStudioDir = Directory('lib/src/views/upload_studio');
      expect(uploadStudioDir.existsSync(), isTrue);
      final uploadStudioFiles = uploadStudioDir
          .listSync(recursive: true, followLinks: false)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'))
          .toList();
      expect(uploadStudioFiles.length, greaterThanOrEqualTo(3));
      for (final file in <File>[
        File('lib/src/views/upload_dialog.dart'),
        ...uploadStudioFiles,
      ]) {
        final dialogSrc = file.readAsStringSync();
        expect(
          dialogSrc,
          isNot(contains('final String? passphrase')),
          reason: '${file.path} must not store nullable cleartext passphrase',
        );
        expect(
          dialogSrc,
          isNot(contains('final String passphrase')),
          reason: '${file.path} must not store cleartext passphrase',
        );
      }

      // Enforce IP-free WASM size budget (< 3.5 MiB) & absence of proprietary server paths / DRM crates (29.10d) and chrono removal (31.11)
      final cargoTomlSrc = File('rust/Cargo.toml').readAsStringSync();
      expect(cargoTomlSrc, isNot(contains('skrifa')));
      expect(cargoTomlSrc, isNot(contains('ab_glyph_rasterizer')));
      expect(cargoTomlSrc, isNot(contains('obfstr')));
      expect(cargoTomlSrc, isNot(contains('chrono')));
      expect(cargoTomlSrc, isNot(contains('[build-dependencies]')));
      final specDoc = File('SPECIFICATION.md').readAsStringSync();
      expect(specDoc, isNot(contains('| `chrono` |')));

      final wasmBytes = File('web/pkg/rust_lib_s3nomi_app_bg.wasm')
          .readAsBytesSync();
      expect(
        wasmBytes.length,
        lessThanOrEqualTo(3670016),
        reason: 'web/pkg/rust_lib_s3nomi_app_bg.wasm must stay within the 3.5 MiB IP-free size budget (29.10d)',
      );
      final wasmLatin1 = String.fromCharCodes(wasmBytes);
      final wasmJsSrc = File('web/pkg/rust_lib_s3nomi_app.js')
          .readAsStringSync();
      final oobWasmBytes = File('web/pkg-oob/s3nomi_oob_wasm_bg.wasm')
          .readAsBytesSync();
      expect(
        oobWasmBytes.length,
        lessThanOrEqualTo(1468006),
        reason: 'web/pkg-oob/s3nomi_oob_wasm_bg.wasm must stay within the strict < 1.4 MiB (1,468,006 B) sidecar size ceiling (34.3, 35.2)',
      );
      final oobWasmLatin1 = String.fromCharCodes(oobWasmBytes);
      final oobWasmJsSrc = File('web/pkg-oob/s3nomi_oob_wasm.js')
          .readAsStringSync();
      expect(
        RegExp(r'\bshared\s*:\s*true\b').hasMatch(oobWasmJsSrc),
        isFalse,
        reason: 'web/pkg-oob/s3nomi_oob_wasm.js must stay single-threaded without shared WebAssembly.Memory (34.3)',
      );
      expect(oobWasmJsSrc, isNot(contains('s3nomiIt')));
      expect(oobWasmLatin1, isNot(contains('s3nomiIt')));
      final oobInspect = _inspectOobWasmBinary(oobWasmBytes);
      expect(
        oobInspect.contentHash,
        equals(_computeExpectedOobRustContentHash()),
        reason: 'Stale web/pkg-oob/s3nomi_oob_wasm_bg.wasm — re-run ./tool/build_oob_wasm.sh',
      );
      expect(
        oobInspect.memoryFlags,
        isNotEmpty,
        reason: 'web/pkg-oob/s3nomi_oob_wasm_bg.wasm must declare WASM linear memory',
      );
      for (final memFlag in oobInspect.memoryFlags) {
        expect(
          memFlag & 0x02,
          equals(0),
          reason:
              'web/pkg-oob/s3nomi_oob_wasm_bg.wasm linear memory must remain unshared/single-threaded (flags=0x${memFlag.toRadixString(16)})',
        );
      }
      final oobJsImportDefs = RegExp(
        r'(?:^|[,{\s])([A-Za-z_$][A-Za-z0-9_$]*)\s*:',
        multiLine: true,
      ).allMatches(oobWasmJsSrc).map((m) => m.group(1)!).toSet();
      for (final impName in oobInspect.importedFuncs) {
        expect(
          oobJsImportDefs,
          contains(impName),
          reason:
              'web/pkg-oob/s3nomi_oob_wasm.js missing WASM Section 2 import shim $impName',
        );
      }
      for (final requiredExport in const <String>[
        'openOobRangeReader',
        'readOobWireRange',
        'oobReaderFileLength',
        'closeOobRangeReader',
        'scrubOobWebrtcCaches',
        's3nomi_oob_get_rust_content_hash',
        'openSealedShareCapsule',
        'streamSharedObject',
        'closeShareCapsule',
        'validateShareSdpAndIce',
      ]) {
        expect(
          oobWasmJsSrc,
          contains('export function $requiredExport('),
          reason:
              'web/pkg-oob/s3nomi_oob_wasm.js missing export $requiredExport',
        );
        expect(
          oobInspect.exportedFuncs,
          contains(requiredExport),
          reason:
              'web/pkg-oob/s3nomi_oob_wasm_bg.wasm missing Section 7 export $requiredExport',
        );
      }

      for (final forbiddenMarker in const <String>[
        'src/admin_client.rs',
        'src/bin/onboard.rs',
        'src/bin/storm.rs',
        'src/bin/recover.rs',
        'benches/payload_inspection.rs',
        'tests/security_redteam_test.rs',
        's3nomi-drm-vault-aead',
        'vault_ciphertexts.bin',
        'crateApiDrm',
      ]) {
        expect(
          wasmLatin1,
          isNot(contains(forbiddenMarker)),
          reason:
              'WASM binary must not embed proprietary server path or DRM marker $forbiddenMarker',
        );
        expect(
          wasmJsSrc,
          isNot(contains(forbiddenMarker)),
          reason:
              'WASM JS glue must not reference proprietary server path or DRM marker $forbiddenMarker',
        );
        expect(
          oobWasmLatin1,
          isNot(contains(forbiddenMarker)),
          reason:
              'OOB WASM sidecar binary must not embed proprietary server path or DRM marker $forbiddenMarker',
        );
        expect(
          oobWasmJsSrc,
          isNot(contains(forbiddenMarker)),
          reason:
              'OOB WASM sidecar JS glue must not reference proprietary server path or DRM marker $forbiddenMarker',
        );
      }
    });

    test('standalone web/share.{html,js} stays < 18 KiB, Flutter-free, inline-script-free, and bypassed by both service workers', () {
      final shareHtmlFile = File('web/share.html');
      final shareJsFile = File('web/share.js');
      expect(shareHtmlFile.existsSync(), isTrue);
      expect(shareJsFile.existsSync(), isTrue);
      final shareHtmlBytes = shareHtmlFile.lengthSync();
      final shareJsBytes = shareJsFile.lengthSync();
      expect(
        shareHtmlBytes + shareJsBytes,
        lessThan(18 * 1024),
        reason:
            'Combined web/share.html ($shareHtmlBytes B) + web/share.js ($shareJsBytes B) must stay strictly < 18 KiB (18,432 B)',
      );

      final html = shareHtmlFile.readAsStringSync();
      final js = shareJsFile.readAsStringSync();
      final sw = File('web/flutter_service_worker.js').readAsStringSync();
      final miniCoi = File('web/mini-coi.js').readAsStringSync();
      final coiBootstrap = File('web/coi_bootstrap.js').readAsStringSync();

      // Zero inline <script> blocks and zero inline on*= event handlers.
      expect(
        RegExp(
          r'<script\b(?![^>]*\bsrc=)',
          caseSensitive: false,
        ).hasMatch(html),
        isFalse,
        reason: 'web/share.html must never embed inline <script> blocks (CSP readiness)',
      );
      expect(html, contains('<script type="module" src="/share.js"></script>'));
      expect(
        RegExp(
          r'<[a-z][^>]*\bon[a-z]+\s*=',
          caseSensitive: false,
        ).hasMatch(html),
        isFalse,
        reason: 'web/share.html must never declare inline on*= event handlers',
      );
      expect(html, contains('<meta name="referrer" content="no-referrer">'));

      for (final forbidden in const <String>[
        'main.dart.js',
        'main.dart.wasm',
        'main.dart.mjs',
        'flutter.js',
        'flutter_bootstrap.js',
        'mini-coi.js',
        'canvaskit',
        'rust_lib_s3nomi_app',
      ]) {
        expect(html.toLowerCase(), isNot(contains(forbidden.toLowerCase())));
        expect(js.toLowerCase(), isNot(contains(forbidden.toLowerCase())));
      }
      expect(js, contains("'/pkg-oob/s3nomi_oob_wasm.js'"));
      for (final (workerName, workerSrc) in <(String, String)>[
        ('web/flutter_service_worker.js', sw),
        ('web/mini-coi.js', miniCoi),
      ]) {
        expect(
          workerSrc,
          contains("reqUrl.pathname.startsWith('/s/')"),
          reason: '$workerName must bypass /s/* share routes',
        );
        expect(
          workerSrc,
          contains("reqUrl.pathname === '/share.html'"),
          reason: '$workerName must bypass /share.html',
        );
        expect(
          workerSrc,
          contains("reqUrl.pathname === '/share.js'"),
          reason: '$workerName must bypass /share.js',
        );
        expect(
          workerSrc,
          contains("reqUrl.pathname.startsWith('/_s3nomi/shares/')"),
          reason: '$workerName must bypass /_s3nomi/shares/* API routes',
        );
      }
      expect(
        coiBootstrap,
        contains("sessionStorage.removeItem('__s3nomi_coi_reloaded')"),
        reason: 'web/coi_bootstrap.js must clear __s3nomi_coi_reloaded once consumed on the non-COI fallback path',
      );
    });

    test('35.3 rust/src/** and lib/** never generate S3 presigned GET URLs (X-Amz-Expires=)', () {
      bool isWordChar(int c) =>
          (c >= 0x30 && c <= 0x39) || // 0-9
          (c >= 0x41 && c <= 0x5A) || // A-Z
          (c >= 0x61 && c <= 0x7A) || // a-z
          c == 0x5F || // _
          c == 0x24; // $

      String stripCommentsPreservingStrings(
        String src, {
        required bool isRust,
      }) {
        final out = StringBuffer();
        final n = src.length;
        int i = 0;
        while (i < n) {
          final c = src.codeUnitAt(i);
          final next = i + 1 < n ? src.codeUnitAt(i + 1) : -1;

          // Line comment `//...`
          if (c == 0x2F && next == 0x2F) {
            out.write(' ');
            i += 2;
            while (i < n && src.codeUnitAt(i) != 0x0A) {
              i++;
            }
            continue;
          }

          // Block comment `/* ... */` (supports Rust nested block comments)
          if (c == 0x2F && next == 0x2A) {
            out.write(' ');
            i += 2;
            int depth = 1;
            while (i < n && depth > 0) {
              final cur = src.codeUnitAt(i);
              final nxt = i + 1 < n ? src.codeUnitAt(i + 1) : -1;
              if (isRust && cur == 0x2F && nxt == 0x2A) {
                depth++;
                i += 2;
              } else if (cur == 0x2A && nxt == 0x2F) {
                depth--;
                i += 2;
              } else {
                if (cur == 0x0A) out.write('\n');
                i++;
              }
            }
            continue;
          }

          if (isRust) {
            // Rust raw strings: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
            final prevIsWord = i > 0 && isWordChar(src.codeUnitAt(i - 1));
            if (!prevIsWord &&
                (c == 0x72 || ((c == 0x62 || c == 0x63) && next == 0x72))) {
              int rPos = c == 0x72 ? i : i + 1;
              int j = rPos + 1;
              int hashes = 0;
              while (j < n && src.codeUnitAt(j) == 0x23) {
                hashes++;
                j++;
              }
              if (j < n && src.codeUnitAt(j) == 0x22) {
                final openEnd = j + 1;
                out.write(src.substring(i, openEnd));
                i = openEnd;
                while (i < n) {
                  final ch = src.codeUnitAt(i);
                  out.writeCharCode(ch);
                  i++;
                  if (ch == 0x22) {
                    int matched = 0;
                    while (matched < hashes &&
                        i + matched < n &&
                        src.codeUnitAt(i + matched) == 0x23) {
                      matched++;
                    }
                    if (matched == hashes) {
                      for (int k = 0; k < hashes; k++) {
                        out.writeCharCode(0x23);
                      }
                      i += hashes;
                      break;
                    }
                  }
                }
                continue;
              }
            }

            // Rust char literals like `'"'`, `'\''`, `'\x22'`, without eating lifetimes (`'a`)
            if (c == 0x27) {
              if (i + 2 < n &&
                  next != 0x5C &&
                  next != 0x27 &&
                  next != 0x0A &&
                  src.codeUnitAt(i + 2) == 0x27) {
                out.write(src.substring(i, i + 3));
                i += 3;
                continue;
              }
              if (next == 0x5C && i + 2 < n) {
                int j = i + 3;
                while (j < n &&
                    j <= i + 12 &&
                    src.codeUnitAt(j) != 0x27 &&
                    src.codeUnitAt(j) != 0x0A) {
                  j++;
                }
                if (j < n && src.codeUnitAt(j) == 0x27) {
                  out.write(src.substring(i, j + 1));
                  i = j + 1;
                  continue;
                }
              }
              out.writeCharCode(c);
              i++;
              continue;
            }

            // Rust standard string literal `"..."` (including `b"..."` / `c"..."`)
            if (c == 0x22) {
              out.writeCharCode(c);
              i++;
              while (i < n) {
                final ch = src.codeUnitAt(i);
                out.writeCharCode(ch);
                i++;
                if (ch == 0x5C && i < n) {
                  out.writeCharCode(src.codeUnitAt(i));
                  i++;
                } else if (ch == 0x22) {
                  break;
                }
              }
              continue;
            }
          } else {
            // Dart raw strings: `r'''...'''`, `r"""..."""`, `r'...'`, `r"..."`
            final prevIsWord = i > 0 && isWordChar(src.codeUnitAt(i - 1));
            if (!prevIsWord && c == 0x72 && (next == 0x27 || next == 0x22)) {
              final q = next;
              final isTriple =
                  i + 3 < n &&
                  src.codeUnitAt(i + 2) == q &&
                  src.codeUnitAt(i + 3) == q;
              final openLen = isTriple ? 4 : 2;
              out.write(src.substring(i, i + openLen));
              i += openLen;
              while (i < n) {
                final ch = src.codeUnitAt(i);
                out.writeCharCode(ch);
                i++;
                if (ch == q) {
                  if (!isTriple) {
                    break;
                  }
                  if (i + 1 < n &&
                      src.codeUnitAt(i) == q &&
                      src.codeUnitAt(i + 1) == q) {
                    out.writeCharCode(q);
                    out.writeCharCode(q);
                    i += 2;
                    break;
                  }
                }
              }
              continue;
            }

            // Dart standard / multi-line string literals: `'...'`, `"..."`, `'''...'''`, `"""..."""`
            if (c == 0x27 || c == 0x22) {
              final q = c;
              final isTriple =
                  i + 2 < n && next == q && src.codeUnitAt(i + 2) == q;
              final openLen = isTriple ? 3 : 1;
              out.write(src.substring(i, i + openLen));
              i += openLen;
              while (i < n) {
                final ch = src.codeUnitAt(i);
                out.writeCharCode(ch);
                i++;
                if (ch == 0x5C && i < n) {
                  out.writeCharCode(src.codeUnitAt(i));
                  i++;
                } else if (ch == q) {
                  if (!isTriple) {
                    break;
                  }
                  if (i + 1 < n &&
                      src.codeUnitAt(i) == q &&
                      src.codeUnitAt(i + 1) == q) {
                    out.writeCharCode(q);
                    out.writeCharCode(q);
                    i += 2;
                    break;
                  }
                }
              }
              continue;
            }
          }

          out.writeCharCode(c);
          i++;
        }
        return out.toString();
      }

      final presignRe = RegExp(r'x-amz-expires\s*=', caseSensitive: false);

      // Self-test comment stripper preserves URL strings containing `//` while ignoring comments.
      expect(
        presignRe.hasMatch(
          stripCommentsPreservingStrings(
            'const u = "https://example.com/k?X-Amz-Expires=300";',
            isRust: false,
          ),
        ),
        isTrue,
        reason: 'URL string literal with // must NOT be stripped as a comment',
      );
      expect(
        presignRe.hasMatch(
          stripCommentsPreservingStrings(
            '// X-Amz-Expires=300 in comment\n/* X-Amz-Expires=300 */',
            isRust: false,
          ),
        ),
        isFalse,
        reason: 'Comments mentioning X-Amz-Expires= must be ignored',
      );
      expect(
        presignRe.hasMatch(
          stripCommentsPreservingStrings(
            "fn f<'a>(c: char) -> &'a str { let _q = '\"'; r#\"https://example.com/k?X-Amz-Expires=300\"# }",
            isRust: true,
          ),
        ),
        isTrue,
        reason: 'Rust lifetime + char quote + raw URL string must stay intact',
      );
      expect(
        presignRe.hasMatch(
          stripCommentsPreservingStrings(
            "fn f<'a>() { /* outer /* X-Amz-Expires=300 */ inner */\n// X-Amz-Expires=300\n }",
            isRust: true,
          ),
        ),
        isFalse,
      );

      for (final rootPath in const <String>['rust/src', 'lib']) {
        final rootDir = Directory(rootPath);
        expect(rootDir.existsSync(), isTrue);
        for (final entity in rootDir.listSync(
          recursive: true,
          followLinks: false,
        )) {
          if (entity is! File) continue;
          final isRust = entity.path.endsWith('.rs');
          final isDart = entity.path.endsWith('.dart');
          if (!isRust && !isDart) {
            continue;
          }
          final stripped = stripCommentsPreservingStrings(
            entity.readAsStringSync(),
            isRust: isRust,
          );
          expect(
            presignRe.hasMatch(stripped),
            isFalse,
            reason:
                '${entity.path} must never generate S3 presigned URLs (X-Amz-Expires=)',
          );
        }
      }
    });

    test('SECURITY.md, PRIVACY.md, COMPLIANCE.md, THREAT_MODEL.md, DISCLAIMER.md, ACCESSIBILITY.md, README.md, and AGENT.md enforce v3 crypto, cleartext metadata disclosure, qualified HIPAA/SOC2 scope, and full exception-free WCAG accessibility', () {
      final securityDoc = File('SECURITY.md').readAsStringSync();
      final privacyDoc = File('PRIVACY.md').readAsStringSync();
      final complianceDoc = File('COMPLIANCE.md').readAsStringSync();
      final threatDoc = File('THREAT_MODEL.md').readAsStringSync();
      final disclaimerDoc = File('DISCLAIMER.md').readAsStringSync();
      final accessDoc = File('ACCESSIBILITY.md').readAsStringSync();
      final readmeDoc = File('README.md').readAsStringSync();
      final agentDoc = File('AGENT.md').readAsStringSync();

      for (final entry in <String, String>{
        'SECURITY.md': securityDoc,
        'PRIVACY.md': privacyDoc,
        'COMPLIANCE.md': complianceDoc,
        'THREAT_MODEL.md': threatDoc,
        'DISCLAIMER.md': disclaimerDoc,
        'README.md': readmeDoc,
      }.entries) {
        expect(
          entry.value,
          isNot(contains('m=4096')),
          reason: '${entry.key} must not reference retired 4 MiB v2 Argon2id',
        );
        expect(
          entry.value,
          isNot(contains('s3nomi-v2-master')),
          reason: '${entry.key} must not reference retired global v2 salt',
        );
        expect(
          entry.value,
          isNot(contains('s3nomi-v2-envelope-subkey')),
          reason: '${entry.key} must not reference retired v2 subkey domain',
        );
        expect(
          entry.value,
          isNot(contains('[16B Salt][12B Nonce]')),
          reason: '${entry.key} must not reference retired 44-byte v2 envelope',
        );
      }

      for (final entry in <String, String>{
        'SECURITY.md': securityDoc,
        'PRIVACY.md': privacyDoc,
        'COMPLIANCE.md': complianceDoc,
        'README.md': readmeDoc,
      }.entries) {
        expect(
          entry.value,
          contains('65,536 KiB'),
          reason: '${entry.key} must document 64 MiB (65,536 KiB) Argon2id',
        );
        expect(
          entry.value,
          contains('s3nomi-v3-argon2id-tenant-salt'),
          reason: '${entry.key} must document per-tenant Argon2id salt',
        );
        expect(
          entry.value,
          contains('s3nomi-v3-envelope-subkey:'),
          reason: '${entry.key} must document v3 BLAKE3 subkey PRF',
        );
        expect(
          entry.value,
          contains(r'S3N\x03'),
          reason: '${entry.key} must document S3N\\x03 v3 STREAM header',
        );
      }

      expect(
        securityDoc.toLowerCase(),
        isNot(contains('or unencrypted metadata')),
      );
      for (final entry in <String, String>{
        'SECURITY.md': securityDoc,
        'PRIVACY.md': privacyDoc,
        'COMPLIANCE.md': complianceDoc,
        'THREAT_MODEL.md': threatDoc,
        'DISCLAIMER.md': disclaimerDoc,
        'README.md': readmeDoc,
      }.entries) {
        expect(
          entry.value.toLowerCase(),
          contains('cleartext'),
          reason: '${entry.key} must disclose cleartext S3 metadata',
        );
        expect(
          entry.value.toLowerCase(),
          contains('filename'),
          reason: '${entry.key} must warn about filenames / object keys',
        );
        expect(
          entry.value,
          contains('ePHI'),
          reason: '${entry.key} must warn against ePHI in filenames/keys',
        );
      }
      expect(securityDoc, contains('plaintext_len + 48'));
      expect(threatDoc, contains('Threat I4'));

      expect(complianceDoc, isNot(contains('Safe Harbor Exempt')));
      expect(complianceDoc, isNot(contains('| **SOC 2 Type II** |')));
      expect(readmeDoc, isNot(contains('HIPAA Safe Harbor')));
      expect(complianceDoc, contains('Not Standalone HIPAA Certification'));
      expect(complianceDoc, contains('Not SOC 2 Audited'));
      expect(
        disclaimerDoc,
        contains('No Standalone HIPAA / SOC 2 Certification'),
      );

      expect(complianceDoc, isNot(contains('ExcludeSemantics')));
      expect(complianceDoc, isNot(contains('Partially Supports')));
      expect(complianceDoc, isNot(contains('SecureCodeView')));
      expect(accessDoc, isNot(contains('ExcludeSemantics')));
      expect(accessDoc, isNot(contains('Supports with Exception')));
      expect(accessDoc, isNot(contains('drm_viewport_semantics')));
      expect(accessDoc, isNot(contains('SecureCodeView')));
      expect(accessDoc, isNot(contains('fixedSize: Size.fromHeight(48)')));
      expect(privacyDoc, contains('AppPersistenceService'));
      expect(privacyDoc, contains('CA92.1'));
      expect(agentDoc, isNot(contains('maximum: 16384` WASM pages')));
      expect(agentDoc, contains('`maximum: 4096` WASM pages = `256 MiB`'));

      final setupDoc = File('SETUP.md').readAsStringSync();
      expect(complianceDoc, contains('ITSAppUsesNonExemptEncryption = true'));
      expect(complianceDoc, contains('ITSEncryptionExportComplianceCode'));
      expect(
        complianceDoc,
        isNot(contains('ITSAppUsesNonExemptEncryption = false')),
      );
      expect(setupDoc, contains('ITSAppUsesNonExemptEncryption = true'));
      expect(setupDoc, contains('ITSEncryptionExportComplianceCode'));
      expect(
        setupDoc,
        isNot(contains('ITSAppUsesNonExemptEncryption = false')),
      );
    });

    test('Root documentation stays aligned on pricing, zero link-sharing advertisement, default pm: siv, zero OS Keychain posture, and path-style S3 CLI configuration', () {
      final repoRoot = Directory.current;
      const allRootDocs = <String>[
        'AGENT.md',
        'README.md',
        'CONTRIBUTING.md',
        'SETUP.md',
        'SPECIFICATION.md',
        'SECURITY.md',
        'PRIVACY.md',
        'COMPLIANCE.md',
        'THREAT_MODEL.md',
        'DISCLAIMER.md',
        'ACCESSIBILITY.md',
        'LAUNCH.md',
        'LAW_ENFORCEMENT.md',
        'SCALING.md',
        'TERMS_OF_SERVICE.md',
      ];
      const forbiddenShareTokens = <String>[
        's3nomi.link',
        's3nomi-v3-share-capability-root-v2',
        'X-S3nomi-Share-Revoke-Token',
        '/_s3nomi/shares',
        'open-share',
        r'S3S\x01',
        'share.html',
        'share.js',
        'sealed_issuer_box',
      ];
      for (final doc in allRootDocs) {
        final content = File('${repoRoot.path}/$doc').readAsStringSync();
        expect(
          content,
          isNot(contains(r'$89')),
          reason: '$doc must not reference retired \$89 annual pricing',
        );
        for (final forbidden in forbiddenShareTokens) {
          expect(
            content,
            isNot(contains(forbidden)),
            reason: '$doc must not advertise link-sharing token "$forbidden"',
          );
        }
      }

      final setupDoc = File('${repoRoot.path}/SETUP.md').readAsStringSync();
      expect(setupDoc, contains('addressing_style = path'));
      expect(setupDoc, contains('force_path_style = true'));
      expect(setupDoc, contains('-o s3.bucket-lookup=path'));
      expect(setupDoc, contains('s3nomi-cli audit-web'));

      final termsDoc = File('${repoRoot.path}/TERMS_OF_SERVICE.md')
          .readAsStringSync();
      expect(termsDoc, contains(r'$100.00 USD/year'));
      expect(termsDoc, contains('LICENSE-MIT'));
      expect(termsDoc, contains('LICENSE-APACHE'));

      final agentDoc = File('${repoRoot.path}/AGENT.md').readAsStringSync();
      expect(agentDoc, contains('COMPILED_SECURITY_EPOCH'));
      expect(agentDoc, contains('SLOT4-SAS4-PIN4'));
      expect(agentDoc, contains(r'S3G\x01'));
      expect(agentDoc, contains('"pm": "siv"'));
      expect(agentDoc, contains('s3nomi-cli audit-web'));
    });

    test('All 15 root Markdown documentation files contain zero broken Markdown links or nonexistent repo paths', () {
      final repoRoot = Directory.current;
      const docsToVerify = <String>[
        'AGENT.md',
        'README.md',
        'CONTRIBUTING.md',
        'SETUP.md',
        'SPECIFICATION.md',
        'SECURITY.md',
        'PRIVACY.md',
        'COMPLIANCE.md',
        'THREAT_MODEL.md',
        'DISCLAIMER.md',
        'ACCESSIBILITY.md',
        'LAUNCH.md',
        'LAW_ENFORCEMENT.md',
        'SCALING.md',
        'TERMS_OF_SERVICE.md',
      ];

      final allBroken = <String>[];
      for (final docPath in docsToVerify) {
        final docFile = File('${repoRoot.path}/$docPath');
        expect(
          docFile.existsSync(),
          isTrue,
          reason: 'Missing required engineering doc $docPath',
        );
        allBroken.addAll(
          collectBrokenMarkdownDocPaths(
            repoRoot: repoRoot,
            docName: docPath,
            markdown: docFile.readAsStringSync(),
          ),
        );
      }
      expect(
        allBroken,
        isEmpty,
        reason:
            'Documentation references nonexistent repository paths:\n${allBroken.join('\n')}',
      );

      // Self-test `collectBrokenMarkdownDocPaths` against synthetic valid & adversarial broken Markdown cases.
      const validSample = '''
See [`AGENT.md`](AGENT.md#2-authoritative-module-map), [spec](<SPECIFICATION.md> "Spec (v3)"), [setup](SETUP.md 'Setup Guide'),
and [multi-line
wrapped label][contributing-ref], [readme-multiline-ref], plus ![icon](web/favicon.png) and <a href="README.md">HTML link</a> <img src="web/favicon.png" alt="icon"> <!-- [ignored](fake_in_comment.md) <a href="fake_in_comment.md"> -->.
Inline paths: `lib/main.dart`, `lib/src/l10n/app_{en,es}.arb`, `rust/src/{api/{mod,payload},crypto_v3/mod}.rs`,
`rust/src/crypto_v3/header.rs:6-31`, `integration_test/*.dart`, `lib/src/rust/**`, `test/<suite>_test.dart`,
`tool/\${SCRIPT}.sh`, `lib/src/\${SUBDIR}/{l10n,app_localizations}.dart`,
`rust_builder/cargokit/LICENSE`, ```flutter test test/repo_hygiene_test.dart```, `<img src="nonexistent_in_code.png">`,
wrapped code span: `flutter test
test/repo_hygiene_test.dart [not_a_link](fake.md)`, escaped tick \\` and [![badge](web/favicon.png)](https://s3nomi.net).
Allowed external/ephemeral: [s3nomi](https://s3nomi.net), `../s3nomi/Cargo.toml`, `build/web/`, `rust/target/dev-ffi/librust_lib_s3nomi_app.so`.

[contributing-ref]: CONTRIBUTING.md 'Contributing Rules'
[readme-multiline-ref]:
  <README.md>
  "README (v3)"

- Indented list fence:
    ```dart
    final f = File('lib/main.dart');
    ```
> [!TIP]
> ```bash
> ./tool/dev.sh quick test/repo_hygiene_test.dart
> ./scripts/test_server.sh 9120 dev-tenant dev-bucket 50
> ```
''';
      expect(
        collectBrokenMarkdownDocPaths(
          repoRoot: repoRoot,
          docName: 'valid_sample.md',
          markdown: validSample,
        ),
        isEmpty,
      );

      const brokenSample = '''
```cargo test test/single_line_triple_tick_missing.dart```
Broken after triple-tick inline: [ghost](lib/src/does_not_exist.dart)
Broken image: ![diagram](web/missing_diagram.png)
Broken angle + single-quote title: [bad](<NONEXISTENT_DOC.md> 'Title')
Broken nested label + wrapped link: [see [1]
details](lib/src/also_missing.dart)
Broken Windows traversal: [evil](lib\\..\\secret.txt)
Broken trailing parent traversal: [evil2](lib/..)
Broken trailing dot link: [bad_dot](lib/main.dart.)
Broken code parent traversal: `rust/src/..`
Broken shell-var brace member: `lib/src/\${SUBDIR}/{l10n,missing_l10n}.dart`
Broken CommonMark backtick desync: ``foo ``` bar`` [after_ticks](NONEXISTENT_AFTER_TICKS.md)
Broken clickable glob link: [glob_link](integration_test/*.dart)
Broken backtick in rust_builder: `rust_builder/cargokit/missing_script.sh`
Broken nested brace member: `rust/src/{api/{mod,missing_mod},crypto_v3/mod}.rs`
Broken wildcard prefix/suffix: `lib/src/l10n/app_nonexistent_*.dart`
Broken recursive glob: `rust/src/**/completely_fake.rs`
Broken placeholder pattern: `test/<suite>_bad_suffix.dart`
Broken undefined reference: [dangling][no-such-ref]

[broken-ref]: scripts/nonexistent_helper.sh

- Indented list fence with missing path:
    ```bash
    flutter test test/nonexistent_indented_suite_test.dart
    ```
> ```bash
> flutter test test/nonexistent_quoted_suite_test.dart
> ```
> ```bash
> echo unclosed_blockquote_fence
Link after unclosed blockquote fence: [post_quote](POST_QUOTE_MISSING.md)
Broken nested badge image: [![Diagram](web/missing_badge.svg)](https://s3nomi.net)
Broken wrapped inline code: `flutter test
test/nonexistent_wrapped_code_test.dart`
Broken after escaped backtick: \\` `lib/src/missing_after_escape.dart` [after_esc](MISSING_AFTER_ESC.md)
Broken sibling traversal: [evil_sib](../s3nomi/../s3nomi_app/lib/missing_sib.dart)
Broken root-slash link: [root_slash](/README.md)
Broken double-slash link: [double_slash](lib//main.dart)
Unclosed angle dest must not swallow next link: [ext](<https://s3nomi.net> unclosed
See [after_unclosed_angle](lib/src/after_unclosed_angle_missing.dart)
Shortcut to broken refs: [broken-multiline-ref] and [broken-spaced-ref]

[broken-multiline-ref]:
  lib/src/multiline_ref_missing.dart
[broken-spaced-ref]: <docs/missing spaced file.md>

Raw HTML links: <a title="a > b" href="lib/src/html_href_missing.dart">link</a> and <img src='web/html_img_missing.png'>
''';
      final detected = collectBrokenMarkdownDocPaths(
        repoRoot: repoRoot,
        docName: 'broken_sample.md',
        markdown: brokenSample,
      );
      expect(detected.length, equals(34), reason: detected.join('\n'));
      expect(
        detected[0],
        contains('test/single_line_triple_tick_missing.dart'),
      );
      expect(detected[1], contains('lib/src/does_not_exist.dart'));
      expect(detected[2], contains('web/missing_diagram.png'));
      expect(detected[3], contains('NONEXISTENT_DOC.md'));
      expect(detected[4], contains('lib/src/also_missing.dart'));
      expect(detected[5], contains('disallowed empty/dot/parent traversal'));
      expect(detected[6], contains('disallowed empty/dot/parent traversal'));
      expect(detected[7], contains('lib/main.dart.'));
      expect(detected[8], contains('disallowed empty/dot/parent traversal'));
      expect(detected[9], contains('missing_l10n.dart'));
      expect(detected[10], contains('NONEXISTENT_AFTER_TICKS.md'));
      expect(detected[11], contains('must not contain globs'));
      expect(detected[12], contains('rust_builder/cargokit/missing_script.sh'));
      expect(detected[13], contains('rust/src/api/missing_mod.rs'));
      expect(detected[14], contains('lib/src/l10n/app_nonexistent_*.dart'));
      expect(detected[15], contains('rust/src/**/completely_fake.rs'));
      expect(detected[16], contains('test/<suite>_bad_suffix.dart'));
      expect(detected[17], contains('no-such-ref'));
      expect(detected[18], contains('scripts/nonexistent_helper.sh'));
      expect(
        detected[19],
        contains('test/nonexistent_indented_suite_test.dart'),
      );
      expect(detected[20], contains('test/nonexistent_quoted_suite_test.dart'));
      expect(detected[21], contains('POST_QUOTE_MISSING.md'));
      expect(detected[22], contains('web/missing_badge.svg'));
      expect(detected[23], contains('test/nonexistent_wrapped_code_test.dart'));
      expect(detected[24], contains('lib/src/missing_after_escape.dart'));
      expect(detected[25], contains('MISSING_AFTER_ESC.md'));
      expect(detected[26], contains('disallowed empty/dot/parent traversal'));
      expect(detected[27], contains('root-leading slash path'));
      expect(detected[28], contains('disallowed empty/dot/parent traversal'));
      expect(
        detected[29],
        contains('lib/src/after_unclosed_angle_missing.dart'),
      );
      expect(detected[30], contains('lib/src/multiline_ref_missing.dart'));
      expect(detected[31], contains('docs/missing spaced file.md'));
      expect(detected[32], contains('lib/src/html_href_missing.dart'));
      expect(detected[33], contains('web/html_img_missing.png'));
    });

    test('Windows and Linux CMake runners wire compile-time official signed release enforcement into detached PQ signature verification', () {
      final winRoot = File('windows/CMakeLists.txt').readAsStringSync();
      final winRunner = File('windows/runner/CMakeLists.txt')
          .readAsStringSync();
      final winMain = File('windows/runner/main.cpp').readAsStringSync();
      final linuxRoot = File('linux/CMakeLists.txt').readAsStringSync();
      final linuxRunner = File('linux/runner/CMakeLists.txt')
          .readAsStringSync();
      final linuxMain = File('linux/runner/main.cc').readAsStringSync();

      expect(winRoot, contains('option(S3NOMI_OFFICIAL_SIGNED_RELEASE'));
      expect(winRunner, contains('S3NOMI_OFFICIAL_SIGNED_RELEASE=1'));
      expect(winRunner, contains('S3NOMI_OFFICIAL_SIGNED_RELEASE=0'));
      expect(
        winMain,
        contains(
          'constexpr bool kOfficialSignedRelease = (S3NOMI_OFFICIAL_SIGNED_RELEASE != 0);',
        ),
      );
      expect(
        winMain,
        contains('kOfficialSignedRelease || env_require_signed_libs'),
      );

      expect(linuxRoot, contains('option(S3NOMI_OFFICIAL_SIGNED_RELEASE'));
      expect(linuxRunner, contains('S3NOMI_OFFICIAL_SIGNED_RELEASE=1'));
      expect(linuxRunner, contains('S3NOMI_OFFICIAL_SIGNED_RELEASE=0'));
      expect(
        linuxMain,
        contains(
          'constexpr bool kOfficialSignedRelease = (S3NOMI_OFFICIAL_SIGNED_RELEASE != 0);',
        ),
      );
      expect(
        linuxMain,
        contains('kOfficialSignedRelease || env_require_signed_libs'),
      );
    });

    test('legal, privacy, compliance, and release docs stay aligned on pricing, zero-email selectors, claim envelopes, and hybrid-PQ release ceremony', () {
      final tos = File('TERMS_OF_SERVICE.md').readAsStringSync();
      final le = File('LAW_ENFORCEMENT.md').readAsStringSync();
      final launch = File('LAUNCH.md').readAsStringSync();
      final privacy = File('PRIVACY.md').readAsStringSync();
      final compliance = File('COMPLIANCE.md').readAsStringSync();

      expect(tos, contains(r'$100.00 USD/year'));
      expect(tos, contains(r'$40.00 USD'));
      expect(tos, contains('30-country European Economic Area'));
      expect(tos, isNot(contains(r'$89')));
      expect(tos, contains('"pm": "siv"'));
      expect(tos, contains('"claim" | "conn" | "rotate"'));

      expect(le, isNot(contains('--email')));
      expect(le, isNot(contains('em1:')));
      expect(le, contains('pr1:'));
      expect(le, contains('zero-email'));

      expect(launch, contains('-DS3NOMI_OFFICIAL_SIGNED_RELEASE=ON'));
      expect(launch, contains('s3nomi-cli sign-release'));
      expect(launch, contains('S3NOMI_SHA256_CLI'));
      expect(launch, contains('./deploy.sh publish-release'));

      expect(privacy, contains('"pm": "siv"'));
      expect(privacy, contains('"claim" | "conn" | "rotate"'));
      expect(compliance, contains('"pm": "siv"'));
      expect(compliance, contains('"claim" | "conn" | "rotate"'));
    });
  });
}
