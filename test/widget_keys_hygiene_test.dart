import 'dart:io';

import 'package:flutter/foundation.dart' show Key, ValueKey;
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/constants/widget_keys.dart';

const Set<String> _keyClassNames = {
  'Key',
  'LocalKey',
  'ValueKey',
  'PageStorageKey',
  'ObjectKey',
  'GlobalKey',
  'GlobalObjectKey',
  'LabeledGlobalKey',
  'UniqueKey',
};

enum _TokenKind { ident, symbol, stringStart, stringText, stringEnd }

class _DartToken {
  final _TokenKind kind;
  final String text;
  final int line;

  const _DartToken({
    required this.kind,
    required this.text,
    required this.line,
  });
}

class _StringScanState {
  final String quote;
  final bool isRaw;
  final bool isMultiline;
  int braceDepth = 0;

  _StringScanState({
    required this.quote,
    required this.isRaw,
    required this.isMultiline,
  });
}

bool _isIdentStart(int cu) =>
    (cu >= 0x41 && cu <= 0x5A) ||
    (cu >= 0x61 && cu <= 0x7A) ||
    cu == 0x5F || // _
    cu == 0x24; // $

bool _isIdentPart(int cu) => _isIdentStart(cu) || (cu >= 0x30 && cu <= 0x39);

/// If a multiline string (`'''`, `"""`, `r'''`, `r"""`) begins with optional
/// horizontal whitespace (` ` or `\t`) followed immediately by `\r\n`, `\r`,
/// or `\n`, Dart strips that leading whitespace + newline from the string value.
(int, int) _skipInitialMultilineNewline(String src, int start, int startLine) {
  final n = src.length;
  var p = start;
  while (p < n) {
    final cu = src.codeUnitAt(p);
    if (cu == 0x20 || cu == 0x09) {
      p++;
      continue;
    }
    if (cu == 0x0D) {
      if (p + 1 < n && src.codeUnitAt(p + 1) == 0x0A) {
        return (p + 2, startLine + 1);
      }
      return (p + 1, startLine + 1);
    }
    if (cu == 0x0A) {
      return (p + 1, startLine + 1);
    }
    break;
  }
  return (start, startLine);
}

/// Single-pass Dart-spec-faithful lexer handling:
/// - optional `#!` script shebang at byte 0,
/// - `//` comments and **nested** `/* /* ... */ */` block comments in all code
///   contexts (including `${...}` string interpolations),
/// - multiline string leading-newline stripping & `\r\n`/`\r` -> `\n` normalization,
/// - single-line string newline recovery,
/// - full Dart escape decoding (`\xHH`, `\uHHHH`, `\u{...}`, etc.), and
/// - exact 1-based line numbers without double-visiting spans.
List<_DartToken> _lexDartTokens(String src) {
  final tokens = <_DartToken>[];
  final stringStack = <_StringScanState>[];
  final n = src.length;
  var i = 0;
  var line = 1;

  // Optional Dart script tag `#!...` at start of file
  if (src.startsWith('#!')) {
    i += 2;
    while (i < n && src.codeUnitAt(i) != 0x0A && src.codeUnitAt(i) != 0x0D) {
      i++;
    }
  }

  int hexVal(int cu) {
    if (cu >= 0x30 && cu <= 0x39) return cu - 0x30;
    if (cu >= 0x41 && cu <= 0x46) return cu - 0x41 + 10;
    if (cu >= 0x61 && cu <= 0x66) return cu - 0x61 + 10;
    return -1;
  }

  while (i < n) {
    // Literal body of an active string (outside `${...}`)
    if (stringStack.isNotEmpty && stringStack.last.braceDepth == 0) {
      final active = stringStack.last;
      final chunkLine = line;
      final buf = StringBuffer();

      while (i < n) {
        if (src.startsWith(active.quote, i)) {
          if (buf.isNotEmpty) {
            tokens.add(
              _DartToken(
                kind: _TokenKind.stringText,
                text: buf.toString(),
                line: chunkLine,
              ),
            );
          }
          tokens.add(
            _DartToken(
              kind: _TokenKind.stringEnd,
              text: active.quote,
              line: line,
            ),
          );
          i += active.quote.length;
          stringStack.removeLast();
          break;
        }

        final cu = src.codeUnitAt(i);

        // Single-line strings cannot span unescaped newlines in Dart.
        if (!active.isMultiline && (cu == 0x0A || cu == 0x0D)) {
          if (buf.isNotEmpty) {
            tokens.add(
              _DartToken(
                kind: _TokenKind.stringText,
                text: buf.toString(),
                line: chunkLine,
              ),
            );
          }
          tokens.add(
            _DartToken(
              kind: _TokenKind.stringEnd,
              text: active.quote,
              line: line,
            ),
          );
          stringStack.removeLast();
          break;
        }

        if (!active.isRaw && cu == 0x5C) {
          if (i + 1 >= n) {
            i++;
            break;
          }
          final next = src.codeUnitAt(i + 1);
          i += 2;
          if (next == 0x0D) {
            if (i < n && src.codeUnitAt(i) == 0x0A) i++;
            line++;
            buf.write('\n');
          } else if (next == 0x0A) {
            line++;
            buf.write('\n');
          } else if (next == 0x6E) {
            buf.write('\n');
          } else if (next == 0x72) {
            buf.write('\r');
          } else if (next == 0x74) {
            buf.write('\t');
          } else if (next == 0x62) {
            buf.write('\b');
          } else if (next == 0x66) {
            buf.write('\f');
          } else if (next == 0x76) {
            buf.write('\v');
          } else if (next == 0x78 && i + 2 <= n) {
            final h1 = hexVal(src.codeUnitAt(i));
            final h2 = hexVal(src.codeUnitAt(i + 1));
            if (h1 >= 0 && h2 >= 0) {
              buf.writeCharCode((h1 << 4) | h2);
              i += 2;
            } else {
              buf.write('x');
            }
          } else if (next == 0x75 && i < n) {
            if (src.codeUnitAt(i) == 0x7B) {
              final close = src.indexOf('}', i + 1);
              if (close != -1) {
                final parsed = int.tryParse(
                  src.substring(i + 1, close),
                  radix: 16,
                );
                if (parsed != null) {
                  buf.writeCharCode(parsed);
                }
                i = close + 1;
              }
            } else if (i + 4 <= n) {
              final parsed = int.tryParse(src.substring(i, i + 4), radix: 16);
              if (parsed != null) {
                buf.writeCharCode(parsed);
                i += 4;
              }
            }
          } else {
            buf.writeCharCode(next);
          }
          continue;
        }

        if (!active.isRaw && cu == 0x24 && i + 1 < n) {
          final nextCu = src.codeUnitAt(i + 1);
          if (nextCu == 0x7B) {
            if (buf.isNotEmpty) {
              tokens.add(
                _DartToken(
                  kind: _TokenKind.stringText,
                  text: buf.toString(),
                  line: chunkLine,
                ),
              );
            }
            tokens.add(
              _DartToken(kind: _TokenKind.symbol, text: r'${', line: line),
            );
            active.braceDepth = 1;
            i += 2;
            break;
          } else if (_isIdentStart(nextCu) && nextCu != 0x24) {
            if (buf.isNotEmpty) {
              tokens.add(
                _DartToken(
                  kind: _TokenKind.stringText,
                  text: buf.toString(),
                  line: chunkLine,
                ),
              );
            }
            tokens.add(
              _DartToken(kind: _TokenKind.symbol, text: r'${', line: line),
            );
            var endIdent = i + 2;
            while (endIdent < n &&
                _isIdentPart(src.codeUnitAt(endIdent)) &&
                src.codeUnitAt(endIdent) != 0x24) {
              endIdent++;
            }
            tokens.add(
              _DartToken(
                kind: _TokenKind.ident,
                text: src.substring(i + 1, endIdent),
                line: line,
              ),
            );
            tokens.add(
              _DartToken(kind: _TokenKind.symbol, text: '}', line: line),
            );
            i = endIdent;
            break;
          }
        }

        // Normalize `\r\n` and `\r` to `\n` inside multiline strings per Dart spec.
        if (cu == 0x0D) {
          if (i + 1 < n && src.codeUnitAt(i + 1) == 0x0A) {
            i += 2;
          } else {
            i++;
          }
          line++;
          buf.write('\n');
          continue;
        }
        if (cu == 0x0A) {
          line++;
          buf.write('\n');
          i++;
          continue;
        }

        buf.writeCharCode(cu);
        i++;
      }
      continue;
    }

    final cu = src.codeUnitAt(i);
    // Whitespace
    if (cu == 0x20 || cu == 0x09 || cu == 0x0B || cu == 0x0C) {
      i++;
      continue;
    }
    if (cu == 0x0D) {
      if (i + 1 < n && src.codeUnitAt(i + 1) == 0x0A) {
        i += 2;
      } else {
        i++;
      }
      line++;
      continue;
    }
    if (cu == 0x0A) {
      line++;
      i++;
      continue;
    }
    // Single-line comment `// ...`
    if (cu == 0x2F && i + 1 < n && src.codeUnitAt(i + 1) == 0x2F) {
      i += 2;
      while (i < n && src.codeUnitAt(i) != 0x0A && src.codeUnitAt(i) != 0x0D) {
        i++;
      }
      continue;
    }
    // Nested multi-line block comment `/* /* ... */ */`
    if (cu == 0x2F && i + 1 < n && src.codeUnitAt(i + 1) == 0x2A) {
      i += 2;
      var commentDepth = 1;
      while (i < n && commentDepth > 0) {
        final c = src.codeUnitAt(i);
        if (c == 0x2F && i + 1 < n && src.codeUnitAt(i + 1) == 0x2A) {
          commentDepth++;
          i += 2;
          continue;
        }
        if (c == 0x2A && i + 1 < n && src.codeUnitAt(i + 1) == 0x2F) {
          commentDepth--;
          i += 2;
          continue;
        }
        if (c == 0x0D) {
          if (i + 1 < n && src.codeUnitAt(i + 1) == 0x0A) {
            i += 2;
          } else {
            i++;
          }
          line++;
          continue;
        }
        if (c == 0x0A) {
          line++;
        }
        i++;
      }
      continue;
    }
    // Raw string `r'...'` / `r"..."` / `r'''...'''` / `r"""..."""`
    if (cu == 0x72 &&
        i + 1 < n &&
        (src.codeUnitAt(i + 1) == 0x27 || src.codeUnitAt(i + 1) == 0x22)) {
      final qChar = src[i + 1];
      final isTriple = i + 4 <= n && src.substring(i + 1, i + 4) == (qChar * 3);
      final quote = isTriple ? (qChar * 3) : qChar;
      tokens.add(
        _DartToken(kind: _TokenKind.stringStart, text: 'r$quote', line: line),
      );
      stringStack.add(
        _StringScanState(quote: quote, isRaw: true, isMultiline: isTriple),
      );
      i += 1 + quote.length;
      if (isTriple) {
        final (nextI, nextLine) = _skipInitialMultilineNewline(src, i, line);
        i = nextI;
        line = nextLine;
      }
      continue;
    }
    // Normal string `'...'` / `"..."` / `'''...'''` / `"""..."""`
    if (cu == 0x27 || cu == 0x22) {
      final qChar = src[i];
      final isTriple = i + 3 <= n && src.substring(i, i + 3) == (qChar * 3);
      final quote = isTriple ? (qChar * 3) : qChar;
      tokens.add(
        _DartToken(kind: _TokenKind.stringStart, text: quote, line: line),
      );
      stringStack.add(
        _StringScanState(quote: quote, isRaw: false, isMultiline: isTriple),
      );
      i += quote.length;
      if (isTriple) {
        final (nextI, nextLine) = _skipInitialMultilineNewline(src, i, line);
        i = nextI;
        line = nextLine;
      }
      continue;
    }
    // Braces inside `${...}` interpolation
    if (cu == 0x7B) {
      if (stringStack.isNotEmpty && stringStack.last.braceDepth > 0) {
        stringStack.last.braceDepth++;
      }
      tokens.add(_DartToken(kind: _TokenKind.symbol, text: '{', line: line));
      i++;
      continue;
    }
    if (cu == 0x7D) {
      if (stringStack.isNotEmpty && stringStack.last.braceDepth > 0) {
        stringStack.last.braceDepth--;
      }
      tokens.add(_DartToken(kind: _TokenKind.symbol, text: '}', line: line));
      i++;
      continue;
    }
    // Identifiers / keywords
    if (_isIdentStart(cu)) {
      final start = i;
      i++;
      while (i < n && _isIdentPart(src.codeUnitAt(i))) {
        i++;
      }
      tokens.add(
        _DartToken(
          kind: _TokenKind.ident,
          text: src.substring(start, i),
          line: line,
        ),
      );
      continue;
    }
    // Single-character punctuation / operators
    tokens.add(_DartToken(kind: _TokenKind.symbol, text: src[i], line: line));
    i++;
  }

  return tokens;
}

class _KeyUsageHit {
  final int line;
  final String className;
  final bool isTearOffOrAlias;
  final List<_DartToken> argTokens;

  const _KeyUsageHit({
    required this.line,
    required this.className,
    required this.isTearOffOrAlias,
    required this.argTokens,
  });
}

/// Skips balanced `< ... >` type arguments starting at `tokens[idx] == '<'`,
/// including Dart 3 record/function type arguments with nested `{...}` or `(...)`.
int? _trySkipTypeArguments(List<_DartToken> tokens, int idx) {
  if (idx >= tokens.length ||
      tokens[idx].kind != _TokenKind.symbol ||
      tokens[idx].text != '<') {
    return idx;
  }
  var angleDepth = 0;
  var braceDepth = 0;
  var parenDepth = 0;
  var p = idx;
  while (p < tokens.length) {
    final t = tokens[p];
    if (t.kind == _TokenKind.symbol) {
      if (t.text == '{') {
        braceDepth++;
      } else if (t.text == '}') {
        if (braceDepth == 0) return null;
        braceDepth--;
      } else if (t.text == '(') {
        parenDepth++;
      } else if (t.text == ')') {
        if (parenDepth == 0) return null;
        parenDepth--;
      } else if (braceDepth == 0 && parenDepth == 0) {
        if (t.text == '<') {
          angleDepth++;
        } else if (t.text == '>') {
          angleDepth--;
          if (angleDepth == 0) return p + 1;
        } else if (t.text == ';') {
          return null;
        }
      }
    }
    p++;
  }
  return null;
}

/// Finds all `Key` / `LocalKey` / `ValueKey` / `PageStorageKey` / `ObjectKey` /
/// `GlobalKey` / `GlobalObjectKey` / `LabeledGlobalKey` / `UniqueKey`:
/// - constructor calls (unnamed, `.new`, or named, with arbitrary `<...>` type args),
/// - constructor tear-offs (`Key.new`, `(Key.new)('x')`),
/// - `typedef` aliases, and
/// - subclass / interface / mixin / `extension type` wrappers (`extends ValueKey<String>`,
///   `implements Key`, `extension type Foo(Key k)`).
List<_KeyUsageHit> _findKeyUsages(String src) {
  final tokens = _lexDartTokens(src);
  final hits = <_KeyUsageHit>[];

  for (var i = 0; i < tokens.length; i++) {
    final tok = tokens[i];

    // Detect `typedef Alias = Key;` / `typedef Alias<T> = ValueKey<T>;`
    if (tok.kind == _TokenKind.ident && tok.text == 'typedef') {
      var p = i + 1;
      while (p < tokens.length &&
          !(tokens[p].kind == _TokenKind.symbol && tokens[p].text == ';')) {
        if (tokens[p].kind == _TokenKind.ident &&
            _keyClassNames.contains(tokens[p].text)) {
          hits.add(
            _KeyUsageHit(
              line: tokens[p].line,
              className: tokens[p].text,
              isTearOffOrAlias: true,
              argTokens: const [],
            ),
          );
        }
        p++;
      }
      continue;
    }

    // Detect `extends` / `implements` / `with` / `on` supertypes referencing Key classes
    if (tok.kind == _TokenKind.ident &&
        (tok.text == 'extends' ||
            tok.text == 'implements' ||
            tok.text == 'with' ||
            tok.text == 'on')) {
      var p = i + 1;
      var angleDepth = 0;
      var braceDepth = 0;
      var parenDepth = 0;
      while (p < tokens.length) {
        final t = tokens[p];
        if (t.kind == _TokenKind.symbol) {
          if (t.text == '<') {
            angleDepth++;
          } else if (t.text == '>' && angleDepth > 0) {
            angleDepth--;
          } else if (t.text == '(') {
            parenDepth++;
          } else if (t.text == ')' && parenDepth > 0) {
            parenDepth--;
          } else if (t.text == '{') {
            if (angleDepth == 0 && parenDepth == 0) break;
            braceDepth++;
          } else if (t.text == '}') {
            if (braceDepth == 0) break;
            braceDepth--;
          } else if (t.text == ';' && angleDepth == 0 && parenDepth == 0) {
            break;
          }
        } else if (t.kind == _TokenKind.ident &&
            _keyClassNames.contains(t.text)) {
          hits.add(
            _KeyUsageHit(
              line: t.line,
              className: t.text,
              isTearOffOrAlias: true,
              argTokens: const [],
            ),
          );
        }
        p++;
      }
      continue;
    }

    // Detect Dart 3 `extension type ... (Key k)` representation types
    if (tok.kind == _TokenKind.ident &&
        tok.text == 'extension' &&
        i + 1 < tokens.length &&
        tokens[i + 1].kind == _TokenKind.ident &&
        tokens[i + 1].text == 'type') {
      var p = i + 2;
      while (p < tokens.length &&
          !(tokens[p].kind == _TokenKind.symbol &&
              (tokens[p].text == '{' || tokens[p].text == ';'))) {
        if (tokens[p].kind == _TokenKind.ident &&
            _keyClassNames.contains(tokens[p].text)) {
          hits.add(
            _KeyUsageHit(
              line: tokens[p].line,
              className: tokens[p].text,
              isTearOffOrAlias: true,
              argTokens: const [],
            ),
          );
        }
        p++;
      }
      continue;
    }

    if (tok.kind != _TokenKind.ident || !_keyClassNames.contains(tok.text)) {
      continue;
    }

    final afterTypeArgs = _trySkipTypeArguments(tokens, i + 1);
    if (afterTypeArgs == null || afterTypeArgs >= tokens.length) continue;

    var cursor = afterTypeArgs;
    var hasNamedMember = false;
    if (tokens[cursor].kind == _TokenKind.symbol &&
        tokens[cursor].text == '.' &&
        cursor + 1 < tokens.length &&
        tokens[cursor + 1].kind == _TokenKind.ident) {
      hasNamedMember = true;
      cursor += 2;
    }

    if (cursor < tokens.length &&
        tokens[cursor].kind == _TokenKind.symbol &&
        tokens[cursor].text == '(') {
      var depth = 1;
      var p = cursor + 1;
      while (p < tokens.length && depth > 0) {
        if (tokens[p].kind == _TokenKind.symbol) {
          if (tokens[p].text == '(') {
            depth++;
          } else if (tokens[p].text == ')') {
            depth--;
            if (depth == 0) break;
          }
        }
        p++;
      }
      if (depth == 0) {
        hits.add(
          _KeyUsageHit(
            line: tok.line,
            className: tok.text,
            isTearOffOrAlias: false,
            argTokens: tokens.sublist(cursor + 1, p),
          ),
        );
      }
    } else if (hasNamedMember) {
      hits.add(
        _KeyUsageHit(
          line: tok.line,
          className: tok.text,
          isTearOffOrAlias: true,
          argTokens: const [],
        ),
      );
    }
  }

  return hits;
}

class _EvaluatedStringArg {
  final bool isFullyConstant;
  final String valueOrLeadingPrefix;

  const _EvaluatedStringArg({
    required this.isFullyConstant,
    required this.valueOrLeadingPrefix,
  });
}

/// Evaluates ONLY pure string-literal / string-concatenation expressions:
/// `<StringLiteral> ( ('+')? <StringLiteral> )*` consuming 100% of [rawTokens].
///
/// Any other operator, method call, conditional (`? :`), comparison (`==`),
/// parenthesized expression, or non-string operand returns `null` (which Test 4
/// rejects immediately), preventing prefix-spoofing expressions such as
/// `'zzz' == '' ? '' : 'btn_connect'` or `'zzz_btn_connect'.substring(4)`.
_EvaluatedStringArg? _evaluateStringArgument(List<_DartToken> rawTokens) {
  var tokens = rawTokens;
  if (tokens.isNotEmpty &&
      tokens.last.kind == _TokenKind.symbol &&
      tokens.last.text == ',') {
    tokens = tokens.sublist(0, tokens.length - 1);
  }
  if (tokens.isEmpty) return null;

  final prefixBuf = StringBuffer();
  var idx = 0;
  var sawString = false;
  var fullyConstant = true;

  while (idx < tokens.length) {
    if (sawString &&
        tokens[idx].kind == _TokenKind.symbol &&
        tokens[idx].text == '+') {
      idx++;
      // `+` must be followed immediately by another string literal!
      if (idx >= tokens.length || tokens[idx].kind != _TokenKind.stringStart) {
        return null;
      }
    } else if (tokens[idx].kind != _TokenKind.stringStart) {
      return null;
    }

    sawString = true;
    idx++; // consume stringStart
    while (idx < tokens.length && tokens[idx].kind != _TokenKind.stringEnd) {
      final seg = tokens[idx];
      if (seg.kind == _TokenKind.stringText) {
        if (fullyConstant) {
          prefixBuf.write(seg.text);
        }
        idx++;
      } else if (seg.kind == _TokenKind.symbol && seg.text == r'${') {
        var depth = 1;
        var p = idx + 1;
        while (p < tokens.length && depth > 0) {
          if (tokens[p].kind == _TokenKind.symbol) {
            if (tokens[p].text == '{' || tokens[p].text == r'${') {
              depth++;
            } else if (tokens[p].text == '}') {
              depth--;
              if (depth == 0) break;
            }
          }
          p++;
        }
        if (depth != 0) return null;
        final innerSlice = tokens.sublist(idx + 1, p);
        final nestedEval = _evaluateStringArgument(innerSlice);
        if (nestedEval != null) {
          if (fullyConstant) {
            prefixBuf.write(nestedEval.valueOrLeadingPrefix);
          }
          if (!nestedEval.isFullyConstant) {
            fullyConstant = false;
          }
        } else {
          // Runtime interpolation hole (e.g. `$i` or `${locale.languageCode}`):
          // stop extending `prefixBuf` and mark non-constant.
          fullyConstant = false;
        }
        idx = p + 1;
      } else {
        return null;
      }
    }
    if (idx >= tokens.length || tokens[idx].kind != _TokenKind.stringEnd) {
      return null;
    }
    idx++; // consume stringEnd
  }

  if (!sawString) return null;
  return _EvaluatedStringArg(
    isFullyConstant: fullyConstant,
    valueOrLeadingPrefix: prefixBuf.toString(),
  );
}

class _HelperContract {
  final String prefix;
  final RegExp fullPattern;
  final Key Function() sampleA;
  final Key Function() sampleB;

  _HelperContract({
    required this.prefix,
    required String pattern,
    required this.sampleA,
    required this.sampleB,
  }) : fullPattern = RegExp(pattern);
}

final Map<String, _HelperContract> _parameterizedHelperContracts = {
  'explorerViewInstance': _HelperContract(
    prefix: 'explorer_',
    pattern: r'^explorer_\d+$',
    sampleA: () => AppKeys.explorerViewInstance(0),
    sampleB: () => AppKeys.explorerViewInstance(1),
  ),
  'breadcrumbSegment': _HelperContract(
    prefix: 'crumb_',
    pattern: r'^crumb_.+$',
    sampleA: () => AppKeys.breadcrumbSegment('alpha'),
    sampleB: () => AppKeys.breadcrumbSegment('beta/'),
  ),
  'subfolderItem': _HelperContract(
    prefix: 'subfolder_item_',
    pattern: r'^subfolder_item_.+$',
    sampleA: () => AppKeys.subfolderItem('docs/'),
    sampleB: () => AppKeys.subfolderItem('src/'),
  ),
  'fileItem': _HelperContract(
    prefix: 'file_item_',
    pattern: r'^file_item_.+$',
    sampleA: () => AppKeys.fileItem('report.bin'),
    sampleB: () => AppKeys.fileItem('notes.txt'),
  ),
  'folderTile': _HelperContract(
    prefix: 'tile_folder_',
    pattern: r'^tile_folder_\d+$',
    sampleA: () => AppKeys.folderTile(0),
    sampleB: () => AppKeys.folderTile(1),
  ),
  'folderGesture': _HelperContract(
    prefix: 'gesture_folder_',
    pattern: r'^gesture_folder_\d+$',
    sampleA: () => AppKeys.folderGesture(0),
    sampleB: () => AppKeys.folderGesture(1),
  ),
  'folderOptions': _HelperContract(
    prefix: 'btn_folder_options_',
    pattern: r'^btn_folder_options_\d+$',
    sampleA: () => AppKeys.folderOptions(0),
    sampleB: () => AppKeys.folderOptions(1),
  ),
  'fileTile': _HelperContract(
    prefix: 'tile_object_',
    pattern: r'^tile_object_\d+$',
    sampleA: () => AppKeys.fileTile(0),
    sampleB: () => AppKeys.fileTile(1),
  ),
  'fileGesture': _HelperContract(
    prefix: 'gesture_object_',
    pattern: r'^gesture_object_\d+$',
    sampleA: () => AppKeys.fileGesture(0),
    sampleB: () => AppKeys.fileGesture(1),
  ),
  'fileOptions': _HelperContract(
    prefix: 'btn_object_options_',
    pattern: r'^btn_object_options_\d+$',
    sampleA: () => AppKeys.fileOptions(0),
    sampleB: () => AppKeys.fileOptions(1),
  ),
  'spooledBadge': _HelperContract(
    prefix: 'badge_spooled_',
    pattern: r'^badge_spooled_\d+$',
    sampleA: () => AppKeys.spooledBadge(0),
    sampleB: () => AppKeys.spooledBadge(1),
  ),
  'scanningCard': _HelperContract(
    prefix: 'card_scanning_',
    pattern: r'^card_scanning_.+$',
    sampleA: () => AppKeys.scanningCard('pkg_a'),
    sampleB: () => AppKeys.scanningCard('pkg_b'),
  ),
  'scanningProgress': _HelperContract(
    prefix: 'progress_scanning_',
    pattern: r'^progress_scanning_.+$',
    sampleA: () => AppKeys.scanningProgress('pkg_a'),
    sampleB: () => AppKeys.scanningProgress('pkg_b'),
  ),
  'uploadingFolderTile': _HelperContract(
    prefix: 'tile_uploading_folder_',
    pattern: r'^tile_uploading_folder_.+$',
    sampleA: () => AppKeys.uploadingFolderTile('dir_a/'),
    sampleB: () => AppKeys.uploadingFolderTile('dir_b/'),
  ),
  'pulsingBar': _HelperContract(
    prefix: 'pulsing_bar_',
    pattern: r'^pulsing_bar_.+$',
    sampleA: () => AppKeys.pulsingBar('dir_a/'),
    sampleB: () => AppKeys.pulsingBar('dir_b/'),
  ),
  'folderSyncUploadProgress': _HelperContract(
    prefix: 'progress_sync_upload_',
    pattern: r'^progress_sync_upload_.+$',
    sampleA: () => AppKeys.folderSyncUploadProgress('dir_a/'),
    sampleB: () => AppKeys.folderSyncUploadProgress('dir_b/'),
  ),
  'downloadingFolderTile': _HelperContract(
    prefix: 'tile_downloading_folder_',
    pattern: r'^tile_downloading_folder_.+$',
    sampleA: () => AppKeys.downloadingFolderTile('dir_a/'),
    sampleB: () => AppKeys.downloadingFolderTile('dir_b/'),
  ),
  'folderDownloadProgressBar': _HelperContract(
    prefix: 'progress_bar_download_',
    pattern: r'^progress_bar_download_.+$',
    sampleA: () => AppKeys.folderDownloadProgressBar('dir_a/'),
    sampleB: () => AppKeys.folderDownloadProgressBar('dir_b/'),
  ),
  'deletingFolderTile': _HelperContract(
    prefix: 'tile_deleting_folder_',
    pattern: r'^tile_deleting_folder_.+$',
    sampleA: () => AppKeys.deletingFolderTile('dir_a/'),
    sampleB: () => AppKeys.deletingFolderTile('dir_b/'),
  ),
  'folderDeleteProgressBar': _HelperContract(
    prefix: 'progress_bar_delete_',
    pattern: r'^progress_bar_delete_.+$',
    sampleA: () => AppKeys.folderDeleteProgressBar('dir_a/'),
    sampleB: () => AppKeys.folderDeleteProgressBar('dir_b/'),
  ),
  'colorPreset': _HelperContract(
    prefix: 'preset_',
    pattern: r'^preset_.+$',
    sampleA: () => AppKeys.colorPreset('oceanBlue'),
    sampleB: () => AppKeys.colorPreset('forestEmerald'),
  ),
  'diagnosticLogEntry': _HelperContract(
    prefix: 'diagnostic_log_entry_',
    pattern: r'^diagnostic_log_entry_\d+$',
    sampleA: () => AppKeys.diagnosticLogEntry(0),
    sampleB: () => AppKeys.diagnosticLogEntry(1),
  ),
  'btnExportGuardianShareFile': _HelperContract(
    prefix: 'btn_export_guardian_share_file_',
    pattern: r'^btn_export_guardian_share_file_\d+$',
    sampleA: () => AppKeys.btnExportGuardianShareFile(1),
    sampleB: () => AppKeys.btnExportGuardianShareFile(2),
  ),
  'btnPreviewGuardianShareQr': _HelperContract(
    prefix: 'btn_preview_guardian_share_qr_',
    pattern: r'^btn_preview_guardian_share_qr_\d+$',
    sampleA: () => AppKeys.btnPreviewGuardianShareQr(1),
    sampleB: () => AppKeys.btnPreviewGuardianShareQr(2),
  ),
  'tileHeldGuardianShare': _HelperContract(
    prefix: 'tile_held_guardian_share_',
    pattern: r'^tile_held_guardian_share_.+$',
    sampleA: () => AppKeys.tileHeldGuardianShare('a4f90001'),
    sampleB: () => AppKeys.tileHeldGuardianShare('b7c80002'),
  ),
  'btnForwardHeldGuardianShare': _HelperContract(
    prefix: 'btn_forward_held_guardian_share_',
    pattern: r'^btn_forward_held_guardian_share_.+$',
    sampleA: () => AppKeys.btnForwardHeldGuardianShare('a4f90001'),
    sampleB: () => AppKeys.btnForwardHeldGuardianShare('b7c80002'),
  ),
  'btnDeleteHeldGuardianShare': _HelperContract(
    prefix: 'btn_delete_held_guardian_share_',
    pattern: r'^btn_delete_held_guardian_share_.+$',
    sampleA: () => AppKeys.btnDeleteHeldGuardianShare('a4f90001'),
    sampleB: () => AppKeys.btnDeleteHeldGuardianShare('b7c80002'),
  ),
  'settingsCategoryContent': _HelperContract(
    prefix: 'settings_category_content_',
    pattern: r'^settings_category_content_.+$',
    sampleA: () => AppKeys.settingsCategoryContent('appearance'),
    sampleB: () => AppKeys.settingsCategoryContent('security'),
  ),
  'connectionTabContent': _HelperContract(
    prefix: 'connection_tab_content_',
    pattern: r'^connection_tab_content_.+$',
    sampleA: () => AppKeys.connectionTabContent('signIn'),
    sampleB: () => AppKeys.connectionTabContent('advanced'),
  ),
};

/// Strips `#!` shebang, `//` comments, and **nested** `/* /* ... */ */` comments
/// outside string literals for structural verification of `widget_keys.dart`.
String _stripCommentsPreservingStrings(String src) {
  final out = StringBuffer();
  final n = src.length;
  var i = 0;

  if (src.startsWith('#!')) {
    i += 2;
    while (i < n && src.codeUnitAt(i) != 0x0A && src.codeUnitAt(i) != 0x0D) {
      i++;
    }
  }

  while (i < n) {
    final ch = src[i];
    if (ch == '/' && i + 1 < n && src[i + 1] == '/') {
      i += 2;
      while (i < n && src.codeUnitAt(i) != 0x0A && src.codeUnitAt(i) != 0x0D) {
        i++;
      }
      continue;
    }
    if (ch == '/' && i + 1 < n && src[i + 1] == '*') {
      i += 2;
      var depth = 1;
      while (i < n && depth > 0) {
        if (src[i] == '/' && i + 1 < n && src[i + 1] == '*') {
          depth++;
          i += 2;
          continue;
        }
        if (src[i] == '*' && i + 1 < n && src[i + 1] == '/') {
          depth--;
          i += 2;
          continue;
        }
        i++;
      }
      out.write(' ');
      continue;
    }
    if (ch == 'r' &&
        i + 1 < n &&
        (src[i + 1] == "'" || src[i + 1] == '"') &&
        (i == 0 || !_isIdentPart(src.codeUnitAt(i - 1)))) {
      final q = src[i + 1];
      final quote = i + 4 <= n && src.substring(i + 1, i + 4) == (q * 3)
          ? (q * 3)
          : q;
      final end = src.indexOf(quote, i + 1 + quote.length);
      final stop = end == -1 ? n : end + quote.length;
      out.write(src.substring(i, stop));
      i = stop;
      continue;
    }
    if (ch == "'" || ch == '"') {
      final isTriple = i + 3 <= n && src.substring(i, i + 3) == (ch * 3);
      final quote = isTriple ? (ch * 3) : ch;
      out.write(quote);
      i += quote.length;
      while (i < n) {
        if (src.codeUnitAt(i) == 0x5C) {
          out.write(src.substring(i, i + 2 <= n ? i + 2 : n));
          i += 2;
          continue;
        }
        if (!isTriple &&
            (src.codeUnitAt(i) == 0x0A || src.codeUnitAt(i) == 0x0D)) {
          break;
        }
        if (src.startsWith(quote, i)) {
          out.write(quote);
          i += quote.length;
          break;
        }
        out.write(src[i]);
        i++;
      }
      continue;
    }
    out.write(ch);
    i++;
  }
  return out.toString();
}

/// Validates every declaration in `AppKeys` and returns its canonical static
/// key value set (`fieldName -> keyValue`).
Map<String, String> _parseAndVerifyAppKeysSource(String rawSrc) {
  expect(
    rawSrc.startsWith('#!'),
    isFalse,
    reason: 'widget_keys.dart must not start with a shebang script tag',
  );
  final cleaned = _stripCommentsPreservingStrings(rawSrc);
  final classMatch = RegExp(r'abstract\s+final\s+class\s+AppKeys\s*\{')
      .firstMatch(cleaned);
  expect(
    classMatch,
    isNotNull,
    reason: 'widget_keys.dart must declare `abstract final class AppKeys`',
  );

  final openBrace = classMatch!.end - 1;
  var depth = 0;
  var closeBrace = -1;
  for (var idx = openBrace; idx < cleaned.length; idx++) {
    if (cleaned[idx] == '{') {
      depth++;
    } else if (cleaned[idx] == '}') {
      depth--;
      if (depth == 0) {
        closeBrace = idx;
        break;
      }
    }
  }
  expect(closeBrace, greaterThan(openBrace));

  final beforeClass = cleaned.substring(0, classMatch.start).trim();
  expect(
    RegExp(
      r"^import\s+'package:flutter/foundation\.dart'\s+show\s+Key,\s*ValueKey\s*;$",
    ).hasMatch(beforeClass),
    isTrue,
    reason: 'widget_keys.dart header must import only Key and ValueKey from flutter/foundation.dart',
  );
  expect(
    cleaned.substring(closeBrace + 1).trim(),
    isEmpty,
    reason: 'widget_keys.dart must not declare top-level items outside AppKeys',
  );

  final body = cleaned.substring(openBrace + 1, closeBrace);
  final constFieldRe = RegExp(
    r"^static\s+const\s+(Key|ValueKey<String>)\s+([A-Za-z][A-Za-z0-9_]*)\s*=\s*"
    r"(Key|ValueKey<String>)\(\s*'([^'$\\\r\n]*)'\s*,?\s*\)$",
    dotAll: true,
  );
  final stringHelperRe = RegExp(
    r"^static\s+String\s+([A-Za-z][A-Za-z0-9_]*)\s*\([^)]+\)\s*=>\s*'[^'\\\r\n]+'$",
    dotAll: true,
  );
  final keyHelperRe = RegExp(
    r'^static\s+(Key|ValueKey<String>)\s+([A-Za-z][A-Za-z0-9_]*)\s*\([^)]+\)\s*=>\s*.+$',
    dotAll: true,
  );

  final staticFields = <String, String>{};
  final valueToField = <String, String>{};
  final duplicates = <String>[];
  final nonCanonical = <String>[];
  final declaredStringHelpers = <String>{};
  final declaredKeyHelpers = <String>{};

  for (final rawStmt in body.split(';')) {
    final stmt = rawStmt.trim();
    if (stmt.isEmpty) continue;

    final cm = constFieldRe.firstMatch(stmt);
    if (cm != null) {
      final lhsType = cm.group(1)!;
      final fieldName = cm.group(2)!;
      final rhsType = cm.group(3)!;
      final keyVal = cm.group(4)!;
      if (lhsType != rhsType) {
        nonCanonical.add(
          'Mismatched Key/ValueKey<String> type on AppKeys.$fieldName: $stmt',
        );
        continue;
      }
      if (keyVal.isEmpty) {
        nonCanonical.add('Empty key string on AppKeys.$fieldName');
        continue;
      }
      final prev = valueToField[keyVal];
      if (prev != null) {
        duplicates.add(
          "Duplicate key value '$keyVal' on AppKeys.$prev and AppKeys.$fieldName",
        );
      } else {
        valueToField[keyVal] = fieldName;
      }
      staticFields[fieldName] = keyVal;
      continue;
    }

    final sm = stringHelperRe.firstMatch(stmt);
    if (sm != null) {
      declaredStringHelpers.add(sm.group(1)!);
      continue;
    }

    final km = keyHelperRe.firstMatch(stmt);
    if (km != null) {
      declaredKeyHelpers.add(km.group(2)!);
      continue;
    }

    nonCanonical.add(stmt);
  }

  expect(
    nonCanonical,
    isEmpty,
    reason:
        'Every AppKeys member must be a canonical `static const Key/ValueKey<String>` '
        'single-quoted field or typed static helper:\n${nonCanonical.join('\n')}',
  );
  expect(duplicates, isEmpty, reason: duplicates.join('\n'));
  expect(
    declaredStringHelpers,
    equals({'subfolderItemValue', 'fileItemValue'}),
  );
  expect(
    declaredKeyHelpers,
    equals(_parameterizedHelperContracts.keys.toSet()),
    reason: 'Keep _parameterizedHelperContracts in 1-to-1 sync with AppKeys helper methods',
  );

  return staticFields;
}

void main() {
  group('AppKeys Centralization & Hygiene Guardrails', () {
    test('Dart lexer & string evaluator catch nested comments, shebangs, multiline newline stripping, record generics, subclassing/extension types, and operator-spoofed strings', () {
      const sample = r"""#! /usr/bin/env dart -- don't break on shebang quotes!
/* outer comment
  /* nested inner comment */
  '''
*/
final k1 = const Key/* comment between head and paren */('alpha');
/*
  '''
*/
final k2 = ValueKey<({String id})>((id: 'record_generic'));
final k3 = Key('${x // quote inside interpolation comment: don't break!
}');
final k4 = '${foo("${const Key('no_dup')}")}';
final k5 = PageStorageKey<String>('page_key');
final k6 = ObjectKey('obj_key');
final k7 = GlobalKey();
final k8 = UniqueKey();
final k9 = ['x'].map(Key.new);
final k10 = (ValueKey<String>.new)('tearoff_invoked');
typedef SneakyKey = Key;
class _SubKey extends ValueKey<String> { const _SubKey(super.value); }
class _ImplKey implements LocalKey {}
extension type const _ExtKey(Key k) {}
final k11 = MyCustomKey('ignored');
final Type typeRefOnly = Key;
void typeAnnotationsOnly(Key? a, ValueKey<String> b) {}
""";
      final hits = _findKeyUsages(sample);
      expect(hits, hasLength(14));
      expect(
        _evaluateStringArgument(hits[0].argTokens)?.valueOrLeadingPrefix,
        equals('alpha'),
      );
      expect(hits[1].className, equals('ValueKey'));
      // Record literal `(id: 'record_generic')` is non-string -> null
      expect(_evaluateStringArgument(hits[1].argTokens), isNull);
      expect(
        _evaluateStringArgument(hits[3].argTokens)?.valueOrLeadingPrefix,
        equals('no_dup'),
      );
      expect(hits[10].isTearOffOrAlias, isTrue); // typedef SneakyKey = Key
      expect(hits[11].isTearOffOrAlias, isTrue); // extends ValueKey<String>
      expect(hits[12].isTearOffOrAlias, isTrue); // implements LocalKey
      expect(hits[13].isTearOffOrAlias, isTrue); // extension type _ExtKey(Key)

      // Verify Dart-spec multiline leading-newline stripping + all string literal forms
      for (final expr in [
        "const Key(r'btn_connect')",
        "const Key('''btn_connect''')",
        "const Key('''\nbtn_connect''')",
        "const Key('''  \t\r\nbtn_connect''')",
        "const Key(r'''\nbtn_connect''')",
        "const Key('btn_' 'connect')",
        "const Key('btn_' + 'connect')",
        r"const Key('btn\x5fconnect')",
        r"const Key('btn\u005fconnect')",
        r"const Key('${'btn_connect'}')",
        "const Key(\n  // comment\n  'btn_connect',\n)",
      ]) {
        final parsed = _findKeyUsages(expr);
        expect(parsed, hasLength(1), reason: expr);
        final eval = _evaluateStringArgument(parsed.single.argTokens);
        expect(eval, isNotNull, reason: expr);
        expect(eval!.isFullyConstant, isTrue, reason: expr);
        expect(eval.valueOrLeadingPrefix, equals('btn_connect'), reason: expr);
      }

      // Verify operator-spoofed / method-chained / ternary expressions return `null` (or empty prefix)
      // so Test 4 rejects them instead of trusting a fake `'zzz'` prefix!
      for (final spoofExpr in [
        "const Key('zzz' == '' ? '' : 'btn_connect')",
        "Key('zzz_' + 'x' == '' ? '' : 'btn_connect')",
        "Key('zzz_btn_connect'.substring(4))",
        "Key('zzz' * 0 + 'btn_connect')",
        "Key('zzz' + someVar)",
      ]) {
        final parsed = _findKeyUsages(spoofExpr);
        expect(parsed, hasLength(1), reason: spoofExpr);
        expect(
          _evaluateStringArgument(parsed.single.argTokens),
          isNull,
          reason: 'Spoofed operator expression must return null: $spoofExpr',
        );
      }

      // Interpolated ternary inside `'${...}'` produces empty leadingPrefix (which Test 4 rejects!)
      final interpSpoof = _findKeyUsages(
        r"const Key('${'zzz' == '' ? '' : 'btn_connect'}')",
      );
      final interpEval = _evaluateStringArgument(interpSpoof.single.argTokens)!;
      expect(interpEval.isFullyConstant, isFalse);
      expect(interpEval.valueOrLeadingPrefix, isEmpty);

      // Multiline dynamic string strips leading `\n` so prefix `'tile_folder_'` is detected!
      final multiDyn = _findKeyUsages("Key('''\ntile_folder_\$i''')");
      final multiDynEval = _evaluateStringArgument(multiDyn.single.argTokens)!;
      expect(multiDynEval.isFullyConstant, isFalse);
      expect(multiDynEval.valueOrLeadingPrefix, equals('tile_folder_'));

      // Verify `_parseAndVerifyAppKeysSource` rejects empty, double-quoted, non-const, and duplicate declarations
      for (final badDecl in [
        "static const Key empty = Key('');",
        'static const Key dbl = Key("btn_connect");',
        "static const Key adj = Key('btn_' 'connect');",
        "static const inferred = Key('x');",
        "static final Key nonConst = const Key('x');",
        "static Key get getterKey => const Key('x');",
        "static ValueKey untypedHelper(int i) => ValueKey('x_\$i');",
      ]) {
        final synthetic =
            "import 'package:flutter/foundation.dart' show Key, ValueKey;\n"
            'abstract final class AppKeys {\n  $badDecl\n}\n';
        expect(
          () => _parseAndVerifyAppKeysSource(synthetic),
          throwsA(isA<TestFailure>()),
          reason: 'Must reject non-canonical AppKeys declaration: $badDecl',
        );
      }
    });

    test('hand-written lib/ sources contain zero uncentralized Key/LocalKey/ValueKey/GlobalKey/ObjectKey/PageStorageKey/UniqueKey instantiations, tear-offs, typedefs, or subclasses', () {
      final violations = <String>[];
      for (final entity in Directory('lib').listSync(recursive: true)) {
        if (entity is! File || !entity.path.endsWith('.dart')) continue;
        final normalized = entity.path.replaceAll('\\', '/');
        if (normalized == 'lib/src/constants/widget_keys.dart' ||
            normalized.startsWith('lib/src/rust/') ||
            normalized.startsWith('lib/src/l10n/')) {
          continue;
        }
        final src = entity.readAsStringSync();
        for (final hit in _findKeyUsages(src)) {
          final kindLabel = hit.isTearOffOrAlias
              ? '${hit.className} tear-off/typedef/subtype'
              : '${hit.className}(...)';
          violations.add('$normalized:${hit.line} -> $kindLabel');
        }
      }
      expect(
        violations,
        isEmpty,
        reason:
            'All production widget and semantic keys in lib/ must be centralized in '
            'lib/src/constants/widget_keys.dart (AppKeys).\nViolations:\n${violations.join('\n')}',
      );
    });

    test('AppKeys exhaustively satisfies canonical declaration rules, parameterized helper contracts, prefix disjointness, and documented key contracts', () {
      final widgetKeysFile = File('lib/src/constants/widget_keys.dart');
      expect(widgetKeysFile.existsSync(), isTrue);
      final src = widgetKeysFile.readAsStringSync();

      final staticFields = _parseAndVerifyAppKeysSource(src);
      expect(staticFields.length, greaterThanOrEqualTo(162));
      final staticValueSet = staticFields.values.toSet();

      final seenPrefixes = <String, String>{};
      for (final entry in _parameterizedHelperContracts.entries) {
        final helperName = entry.key;
        final contract = entry.value;

        final prevHelper = seenPrefixes[contract.prefix];
        expect(
          prevHelper,
          isNull,
          reason:
              "Duplicate parameterized prefix '${contract.prefix}' between $prevHelper and $helperName",
        );
        seenPrefixes[contract.prefix] = helperName;

        final keyA = contract.sampleA();
        final keyB = contract.sampleB();
        expect(keyA, isA<ValueKey<String>>(), reason: helperName);
        expect(keyB, isA<ValueKey<String>>(), reason: helperName);
        final valA = (keyA as ValueKey<String>).value;
        final valB = (keyB as ValueKey<String>).value;
        expect(
          valA,
          isNot(equals(valB)),
          reason: '$helperName must vary with input',
        );
        expect(
          valA.startsWith(contract.prefix),
          isTrue,
          reason:
              "$helperName output '$valA' must start with '${contract.prefix}'",
        );
        expect(
          contract.fullPattern.hasMatch(valA),
          isTrue,
          reason:
              "$helperName output '$valA' must match ${contract.fullPattern.pattern}",
        );
        expect(
          contract.fullPattern.hasMatch(valB),
          isTrue,
          reason:
              "$helperName output '$valB' must match ${contract.fullPattern.pattern}",
        );
        expect(
          staticValueSet.contains(valA),
          isFalse,
          reason:
              "$helperName output '$valA' collides with a static AppKeys constant",
        );
        expect(
          staticValueSet.contains(valB),
          isFalse,
          reason:
              "$helperName output '$valB' collides with a static AppKeys constant",
        );
      }

      expect(
        AppKeys.viewStorageExplorer,
        equals(const Key('view_storage_explorer')),
      );
      expect(
        AppKeys.viewBucketExplorer,
        equals(const Key('view_bucket_explorer')),
      );
      expect(
        AppKeys.materialShell,
        equals(const ValueKey<String>('material_shell')),
      );
      expect(
        AppKeys.cupertinoShell,
        equals(const ValueKey<String>('cupertino_shell')),
      );
      expect(
        AppKeys.fluentShell,
        equals(const ValueKey<String>('fluent_shell')),
      );
      expect(
        AppKeys.progressSyncUpload,
        equals(const Key('progress_sync_upload')),
      );
      expect(
        AppKeys.subfolderItem('docs/'),
        equals(ValueKey<String>(AppKeys.subfolderItemValue('docs/'))),
      );
      expect(
        AppKeys.fileItem('report.bin'),
        equals(ValueKey<String>(AppKeys.fileItemValue('report.bin'))),
      );
    });

    test('test/ and integration_test/ do not bypass AppKeys with static, raw, escaped, multiline, concatenated, interpolated, torn-off, or subclassed production keys', () {
      final widgetKeysSrc = File('lib/src/constants/widget_keys.dart')
          .readAsStringSync();
      final productionStaticValues = _parseAndVerifyAppKeysSource(widgetKeysSrc)
          .values
          .toSet();
      final parameterizedContracts = _parameterizedHelperContracts.values
          .toList();

      final violations = <String>[];
      for (final dirName in ['test', 'integration_test']) {
        for (final entity in Directory(dirName).listSync(recursive: true)) {
          if (entity is! File || !entity.path.endsWith('.dart')) continue;
          final normalized = entity.path.replaceAll('\\', '/');
          if (normalized == 'test/widget_keys_hygiene_test.dart') continue;
          final src = entity.readAsStringSync();
          for (final hit in _findKeyUsages(src)) {
            if (hit.isTearOffOrAlias) {
              violations.add(
                '$normalized:${hit.line} -> ${hit.className} tear-off/typedef/subtype is forbidden; use AppKeys.*',
              );
              continue;
            }
            final eval = _evaluateStringArgument(hit.argTokens);
            if (eval == null) {
              if (hit.className != 'GlobalKey' &&
                  hit.className != 'UniqueKey') {
                violations.add(
                  '$normalized:${hit.line} -> ${hit.className}(...) must use a pure string literal test key or AppKeys.*',
                );
              }
              continue;
            }
            if (eval.isFullyConstant) {
              final val = eval.valueOrLeadingPrefix;
              final matchesProd =
                  productionStaticValues.contains(val) ||
                  parameterizedContracts.any(
                    (c) => c.fullPattern.hasMatch(val),
                  );
              if (matchesProd) {
                violations.add(
                  "$normalized:${hit.line} -> ${hit.className}('$val') must use AppKeys.*",
                );
              }
            } else {
              final leadingPrefix = eval.valueOrLeadingPrefix;
              final overlapsProd =
                  leadingPrefix.isEmpty ||
                  productionStaticValues.any(
                    (v) => v.startsWith(leadingPrefix),
                  ) ||
                  parameterizedContracts.any(
                    (c) =>
                        leadingPrefix.startsWith(c.prefix) ||
                        c.prefix.startsWith(leadingPrefix),
                  );
              if (overlapsProd) {
                violations.add(
                  "$normalized:${hit.line} -> dynamic ${hit.className}('$leadingPrefix...') overlaps AppKeys namespace; use AppKeys.*",
                );
              }
            }
          }
        }
      }
      expect(
        violations,
        isEmpty,
        reason:
            'Tests must reference production widget keys via AppKeys instead of raw/interpolated strings:\n'
            '${violations.join('\n')}',
      );
    });
  });
}
