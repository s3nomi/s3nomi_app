#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyntaxKind {
    Keyword,
    Type,
    Function,
    Comment,
    StringLiteral,
    Number,
    Macro,
    Punctuation,
    Operator,
    Plain,
}

#[derive(Clone, Copy, Debug)]
pub struct RgbaColor(pub u8, pub u8, pub u8, pub u8);

impl RgbaColor {
    pub const BACKGROUND: Self = Self(0x18, 0x18, 0x25, 0xff);
    pub const GUTTER_BG: Self = Self(0x11, 0x11, 0x1b, 0xff);
    pub const GUTTER_BORDER: Self = Self(0x31, 0x32, 0x44, 0xff);
    pub const GUTTER_TEXT: Self = Self(0x6c, 0x70, 0x86, 0xff);
    pub const LINE_HIGHLIGHT: Self = Self(0x21, 0x21, 0x33, 0xff);

    pub const KEYWORD: Self = Self(0xcb, 0xa6, 0xf7, 0xff);
    pub const TYPE: Self = Self(0x89, 0xb4, 0xfa, 0xff);
    pub const FUNCTION: Self = Self(0xa6, 0xe3, 0xa1, 0xff);
    pub const STRING: Self = Self(0xf9, 0xe2, 0xaf, 0xff);
    pub const NUMBER: Self = Self(0xfa, 0xb3, 0x87, 0xff);
    pub const COMMENT: Self = Self(0x6c, 0x70, 0x86, 0xff);
    pub const MACRO: Self = Self(0xee, 0x99, 0xa0, 0xff);
    pub const PUNCTUATION: Self = Self(0x93, 0x99, 0xb2, 0xff);
    pub const OPERATOR: Self = Self(0x89, 0xdc, 0xeb, 0xff);
    pub const PLAIN: Self = Self(0xcd, 0xd6, 0xf4, 0xff);
}

impl SyntaxKind {
    pub fn color(&self) -> RgbaColor {
        match self {
            SyntaxKind::Keyword => RgbaColor::KEYWORD,
            SyntaxKind::Type => RgbaColor::TYPE,
            SyntaxKind::Function => RgbaColor::FUNCTION,
            SyntaxKind::Comment => RgbaColor::COMMENT,
            SyntaxKind::StringLiteral => RgbaColor::STRING,
            SyntaxKind::Number => RgbaColor::NUMBER,
            SyntaxKind::Macro => RgbaColor::MACRO,
            SyntaxKind::Punctuation => RgbaColor::PUNCTUATION,
            SyntaxKind::Operator => RgbaColor::OPERATOR,
            SyntaxKind::Plain => RgbaColor::PLAIN,
        }
    }
}

pub struct SyntaxSpan<'a> {
    pub text: &'a str,
    pub kind: SyntaxKind,
}

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while",
];

const BUILTIN_TYPES: &[&str] = &[
    "bool", "char", "str", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64",
    "i128", "isize", "f32", "f64", "String", "Vec", "Option", "Result", "Some", "None", "Ok",
    "Err", "Arc", "Rc", "Box", "Mutex", "RwLock", "HashMap", "BTreeMap", "HashSet", "BTreeSet",
    "Cell", "RefCell", "Pin",
];

pub fn tokenize_line(line: &str) -> Vec<SyntaxSpan<'_>> {
    let mut spans = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let len = chars.len();
    let mut i = 0;

    let byte_indices: Vec<usize> = line.char_indices().map(|(idx, _)| idx).collect();
    let get_slice = |start_char: usize, end_char: usize| -> &str {
        let start_byte = if start_char < byte_indices.len() {
            byte_indices[start_char]
        } else {
            line.len()
        };
        let end_byte = if end_char < byte_indices.len() {
            byte_indices[end_char]
        } else {
            line.len()
        };
        &line[start_byte..end_byte]
    };

    while i < len {
        // Line comment
        if chars[i] == '/' && i + 1 < len && chars[i + 1] == '/' {
            spans.push(SyntaxSpan {
                text: get_slice(i, len),
                kind: SyntaxKind::Comment,
            });
            break;
        }

        // String literal
        if chars[i] == '"' {
            let start = i;
            i += 1;
            while i < len {
                if chars[i] == '\\' && i + 1 < len {
                    i += 2;
                } else if chars[i] == '"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            spans.push(SyntaxSpan {
                text: get_slice(start, i),
                kind: SyntaxKind::StringLiteral,
            });
            continue;
        }

        // Char literal
        if chars[i] == '\'' && i + 2 < len && (chars[i + 2] == '\'' || (chars[i + 1] == '\\' && i + 3 < len && chars[i + 3] == '\'')) {
            let start = i;
            i += 1;
            while i < len && chars[i] != '\'' {
                if chars[i] == '\\' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i < len {
                i += 1;
            }
            spans.push(SyntaxSpan {
                text: get_slice(start, i),
                kind: SyntaxKind::StringLiteral,
            });
            continue;
        }

        // Number literal
        if chars[i].is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '_') {
                i += 1;
            }
            spans.push(SyntaxSpan {
                text: get_slice(start, i),
                kind: SyntaxKind::Number,
            });
            continue;
        }

        // Identifiers and keywords
        if chars[i].is_alphabetic() || chars[i] == '_' {
            let start = i;
            while i < len && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word = get_slice(start, i);

            // Macro check: e.g. println! or tokio::select!
            if i < len && chars[i] == '!' && (i + 1 >= len || chars[i + 1] != '=') {
                i += 1;
                spans.push(SyntaxSpan {
                    text: get_slice(start, i),
                    kind: SyntaxKind::Macro,
                });
                continue;
            }

            // Keyword check
            if RUST_KEYWORDS.contains(&word) {
                spans.push(SyntaxSpan {
                    text: word,
                    kind: SyntaxKind::Keyword,
                });
                continue;
            }

            // Built-in type check or PascalCase type
            if BUILTIN_TYPES.contains(&word)
                || (word.chars().next().map(|c| c.is_uppercase()).unwrap_or(false)
                    && !word.chars().all(|c| c.is_uppercase()))
            {
                spans.push(SyntaxSpan {
                    text: word,
                    kind: SyntaxKind::Type,
                });
                continue;
            }

            // Function declaration check (preceded by fn)
            let prev_non_ws = spans
                .iter()
                .rev()
                .find(|s| !s.text.trim().is_empty())
                .map(|s| s.text);
            if prev_non_ws == Some("fn") {
                spans.push(SyntaxSpan {
                    text: word,
                    kind: SyntaxKind::Function,
                });
                continue;
            }

            spans.push(SyntaxSpan {
                text: word,
                kind: SyntaxKind::Plain,
            });
            continue;
        }

        // Punctuation / Operators
        let c = chars[i];
        let start = i;
        i += 1;
        if c == ':' && i < len && chars[i] == ':' {
            i += 1;
            spans.push(SyntaxSpan {
                text: get_slice(start, i),
                kind: SyntaxKind::Punctuation,
            });
        } else if (c == '-' && i < len && chars[i] == '>')
            || (c == '=' && i < len && chars[i] == '>')
            || (c == '&' && i < len && chars[i] == '&')
            || (c == '|' && i < len && chars[i] == '|')
            || (c == '=' && i < len && chars[i] == '=')
            || (c == '!' && i < len && chars[i] == '=')
        {
            i += 1;
            spans.push(SyntaxSpan {
                text: get_slice(start, i),
                kind: SyntaxKind::Operator,
            });
        } else if matches!(c, '{' | '}' | '(' | ')' | '[' | ']' | ';' | ',' | '.' | ':') {
            spans.push(SyntaxSpan {
                text: get_slice(start, start + 1),
                kind: SyntaxKind::Punctuation,
            });
        } else if matches!(c, '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '!' | '=' | '<' | '>') {
            spans.push(SyntaxSpan {
                text: get_slice(start, start + 1),
                kind: SyntaxKind::Operator,
            });
        } else {
            // Whitespace or other characters
            spans.push(SyntaxSpan {
                text: get_slice(start, start + 1),
                kind: SyntaxKind::Plain,
            });
        }
    }

    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tokenize_rust_line() {
        let line = "    pub async fn upload_object(key: &str) -> Result<u64, String> { // upload";
        let spans = tokenize_line(line);

        assert!(spans.iter().any(|s| s.text == "pub" && s.kind == SyntaxKind::Keyword));
        assert!(spans.iter().any(|s| s.text == "async" && s.kind == SyntaxKind::Keyword));
        assert!(spans.iter().any(|s| s.text == "fn" && s.kind == SyntaxKind::Keyword));
        assert!(spans.iter().any(|s| s.text == "upload_object" && s.kind == SyntaxKind::Function));
        assert!(spans.iter().any(|s| s.text == "str" && s.kind == SyntaxKind::Type));
        assert!(spans.iter().any(|s| s.text == "Result" && s.kind == SyntaxKind::Type));
        assert!(spans.iter().any(|s| s.text == "u64" && s.kind == SyntaxKind::Type));
        assert!(spans.iter().any(|s| s.text == "String" && s.kind == SyntaxKind::Type));
        assert!(spans.iter().any(|s| s.text.contains("// upload") && s.kind == SyntaxKind::Comment));
    }
}
