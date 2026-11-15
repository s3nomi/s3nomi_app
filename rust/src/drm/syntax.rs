use crate::api::client::AppColorPreset;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RgbaColor(pub u8, pub u8, pub u8, pub u8);

impl RgbaColor {
    pub const BACKGROUND: Self = Self(0x18, 0x18, 0x25, 0xff);
    pub const GUTTER_BG: Self = Self(0x11, 0x11, 0x1b, 0xff);
    pub const GUTTER_BORDER: Self = Self(0x31, 0x32, 0x44, 0xff);
    pub const GUTTER_TEXT: Self = Self(0x94, 0xa3, 0xb8, 0xff);
    pub const LINE_HIGHLIGHT: Self = Self(0x21, 0x21, 0x33, 0xff);

    pub const KEYWORD: Self = Self(0xcb, 0xa6, 0xf7, 0xff);
    pub const TYPE: Self = Self(0x89, 0xb4, 0xfa, 0xff);
    pub const FUNCTION: Self = Self(0xa6, 0xe3, 0xa1, 0xff);
    pub const STRING: Self = Self(0xf9, 0xe2, 0xaf, 0xff);
    pub const NUMBER: Self = Self(0xfa, 0xb3, 0x87, 0xff);
    pub const COMMENT: Self = Self(0x94, 0xa3, 0xb8, 0xff);
    pub const MACRO: Self = Self(0xee, 0x99, 0xa0, 0xff);
    pub const PUNCTUATION: Self = Self(0x93, 0x99, 0xb2, 0xff);
    pub const OPERATOR: Self = Self(0x89, 0xdc, 0xeb, 0xff);
    pub const PLAIN: Self = Self(0xcd, 0xd6, 0xf4, 0xff);

    /// Compute relative luminance according to WCAG 2.1 specifications.
    pub fn luminance(&self) -> f64 {
        let channel = |c: u8| -> f64 {
            let v = (c as f64) / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(self.0) + 0.7152 * channel(self.1) + 0.0722 * channel(self.2)
    }

    /// Compute WCAG 2.1 contrast ratio against another color (1.0 to 21.0).
    pub fn contrast_ratio(&self, other: &RgbaColor) -> f64 {
        let l1 = self.luminance();
        let l2 = other.luminance();
        let (lighter, darker) = if l1 > l2 { (l1, l2) } else { (l2, l1) };
        (lighter + 0.05) / (darker + 0.05)
    }
}

/// Dynamic syntax highlighting and editor palette harmonized with [AppColorPreset] and brightness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmCodePalette {
    pub bg: RgbaColor,
    pub gutter_bg: RgbaColor,
    pub gutter_border: RgbaColor,
    pub gutter_text: RgbaColor,
    pub keyword: RgbaColor,
    pub r#type: RgbaColor,
    pub function: RgbaColor,
    pub string: RgbaColor,
    pub number: RgbaColor,
    pub comment: RgbaColor,
    pub r#macro: RgbaColor,
    pub punctuation: RgbaColor,
    pub operator: RgbaColor,
    pub plain: RgbaColor,
    pub badge: RgbaColor,
}

impl DrmCodePalette {
    /// Resolves the harmonious palette matching the active theme color preset and mode.
    pub fn for_preset(preset: Option<AppColorPreset>, is_dark: bool) -> Self {
        let preset = preset.unwrap_or(AppColorPreset::OceanBlue);
        if is_dark {
            match preset {
                AppColorPreset::OceanBlue => Self {
                    bg: RgbaColor(0x0f, 0x17, 0x2a, 0xff),
                    gutter_bg: RgbaColor(0x0a, 0x0f, 0x1d, 0xff),
                    gutter_border: RgbaColor(0x1e, 0x29, 0x3b, 0xff),
                    gutter_text: RgbaColor(0x94, 0xa3, 0xb8, 0xff),
                    keyword: RgbaColor(0x38, 0xbd, 0xf8, 0xff),
                    r#type: RgbaColor(0x2d, 0xd4, 0xbf, 0xff),
                    function: RgbaColor(0x60, 0xa5, 0xfa, 0xff),
                    string: RgbaColor(0x4a, 0xde, 0x80, 0xff),
                    number: RgbaColor(0xfb, 0xbf, 0x24, 0xff),
                    comment: RgbaColor(0x94, 0xa3, 0xb8, 0xff),
                    r#macro: RgbaColor(0xc0, 0x84, 0xfc, 0xff),
                    punctuation: RgbaColor(0x94, 0xa3, 0xb8, 0xff),
                    operator: RgbaColor(0x22, 0xd3, 0xee, 0xff),
                    plain: RgbaColor(0xf1, 0xf5, 0xf9, 0xff),
                    badge: RgbaColor(0x38, 0xbd, 0xf8, 0x40),
                },
                AppColorPreset::ForestEmerald => Self {
                    bg: RgbaColor(0x06, 0x20, 0x15, 0xff),
                    gutter_bg: RgbaColor(0x03, 0x14, 0x0c, 0xff),
                    gutter_border: RgbaColor(0x13, 0x3e, 0x29, 0xff),
                    gutter_text: RgbaColor(0x86, 0xb3, 0x9d, 0xff),
                    keyword: RgbaColor(0x86, 0xef, 0xac, 0xff),
                    r#type: RgbaColor(0x5e, 0xea, 0xd4, 0xff),
                    function: RgbaColor(0x4a, 0xde, 0x80, 0xff),
                    string: RgbaColor(0xfd, 0xba, 0x74, 0xff),
                    number: RgbaColor(0xfc, 0xd3, 0x4d, 0xff),
                    comment: RgbaColor(0x86, 0xb3, 0x9d, 0xff),
                    r#macro: RgbaColor(0x6e, 0xe7, 0xb7, 0xff),
                    punctuation: RgbaColor(0x9c, 0xb8, 0xa9, 0xff),
                    operator: RgbaColor(0x34, 0xd3, 0x99, 0xff),
                    plain: RgbaColor(0xec, 0xfd, 0xf5, 0xff),
                    badge: RgbaColor(0x86, 0xef, 0xac, 0x40),
                },
                AppColorPreset::NordicSlate => Self {
                    bg: RgbaColor(0x16, 0x1b, 0x22, 0xff),
                    gutter_bg: RgbaColor(0x0d, 0x11, 0x17, 0xff),
                    gutter_border: RgbaColor(0x30, 0x36, 0x3d, 0xff),
                    gutter_text: RgbaColor(0x8b, 0x94, 0x9e, 0xff),
                    keyword: RgbaColor(0xff, 0x7b, 0x72, 0xff),
                    r#type: RgbaColor(0x79, 0xc0, 0xff, 0xff),
                    function: RgbaColor(0xd2, 0xa8, 0xff, 0xff),
                    string: RgbaColor(0xa5, 0xd6, 0xff, 0xff),
                    number: RgbaColor(0xff, 0xa6, 0x57, 0xff),
                    comment: RgbaColor(0x8b, 0x94, 0x9e, 0xff),
                    r#macro: RgbaColor(0x7e, 0xe7, 0x87, 0xff),
                    punctuation: RgbaColor(0xc9, 0xd1, 0xd9, 0xff),
                    operator: RgbaColor(0x79, 0xc0, 0xff, 0xff),
                    plain: RgbaColor(0xf0, 0xf6, 0xfc, 0xff),
                    badge: RgbaColor(0x79, 0xc0, 0xff, 0x40),
                },
                AppColorPreset::SunsetAmber => Self {
                    bg: RgbaColor(0x1f, 0x14, 0x12, 0xff),
                    gutter_bg: RgbaColor(0x14, 0x0c, 0x0a, 0xff),
                    gutter_border: RgbaColor(0x43, 0x26, 0x1f, 0xff),
                    gutter_text: RgbaColor(0xbc, 0x96, 0x8b, 0xff),
                    keyword: RgbaColor(0xff, 0x8a, 0x65, 0xff),
                    r#type: RgbaColor(0xff, 0xb7, 0x4d, 0xff),
                    function: RgbaColor(0xff, 0xd5, 0x4f, 0xff),
                    string: RgbaColor(0xc5, 0xe1, 0xa5, 0xff),
                    number: RgbaColor(0xff, 0xab, 0x91, 0xff),
                    comment: RgbaColor(0xbc, 0x96, 0x8b, 0xff),
                    r#macro: RgbaColor(0xff, 0x8a, 0x65, 0xff),
                    punctuation: RgbaColor(0xd7, 0xcc, 0xc8, 0xff),
                    operator: RgbaColor(0xff, 0xa7, 0x26, 0xff),
                    plain: RgbaColor(0xfb, 0xe9, 0xe7, 0xff),
                    badge: RgbaColor(0xff, 0x8a, 0x65, 0x40),
                },
                AppColorPreset::RoyalPurple => Self {
                    bg: RgbaColor(0x17, 0x10, 0x26, 0xff),
                    gutter_bg: RgbaColor(0x0e, 0x0a, 0x1a, 0xff),
                    gutter_border: RgbaColor(0x38, 0x25, 0x56, 0xff),
                    gutter_text: RgbaColor(0xa9, 0x92, 0xc4, 0xff),
                    keyword: RgbaColor(0xce, 0x93, 0xd8, 0xff),
                    r#type: RgbaColor(0xb3, 0x9d, 0xdb, 0xff),
                    function: RgbaColor(0xe1, 0xbe, 0xe7, 0xff),
                    string: RgbaColor(0x80, 0xcb, 0xc4, 0xff),
                    number: RgbaColor(0xff, 0xb7, 0x4d, 0xff),
                    comment: RgbaColor(0xa9, 0x92, 0xc4, 0xff),
                    r#macro: RgbaColor(0xf4, 0x8f, 0xb1, 0xff),
                    punctuation: RgbaColor(0xd1, 0xc4, 0xe9, 0xff),
                    operator: RgbaColor(0xce, 0x93, 0xd8, 0xff),
                    plain: RgbaColor(0xf5, 0xee, 0xfb, 0xff),
                    badge: RgbaColor(0xce, 0x93, 0xd8, 0x40),
                },
                AppColorPreset::HighContrastMono => Self {
                    bg: RgbaColor(0x00, 0x00, 0x00, 0xff),
                    gutter_bg: RgbaColor(0x0d, 0x0d, 0x0d, 0xff),
                    gutter_border: RgbaColor(0xff, 0xff, 0xff, 0xff),
                    gutter_text: RgbaColor(0xd5, 0xd5, 0xd5, 0xff),
                    keyword: RgbaColor(0xff, 0xff, 0x00, 0xff),
                    r#type: RgbaColor(0x00, 0xff, 0xff, 0xff),
                    function: RgbaColor(0x55, 0xff, 0x55, 0xff),
                    string: RgbaColor(0xff, 0x99, 0x99, 0xff),
                    number: RgbaColor(0xff, 0xd7, 0x00, 0xff),
                    comment: RgbaColor(0xbb, 0xbb, 0xbb, 0xff),
                    r#macro: RgbaColor(0xff, 0x55, 0xff, 0xff),
                    punctuation: RgbaColor(0xff, 0xff, 0xff, 0xff),
                    operator: RgbaColor(0x00, 0xff, 0xff, 0xff),
                    plain: RgbaColor(0xff, 0xff, 0xff, 0xff),
                    badge: RgbaColor(0xff, 0xff, 0xff, 0x60),
                },
            }
        } else {
            match preset {
                AppColorPreset::OceanBlue => Self {
                    bg: RgbaColor(0xf8, 0xfa, 0xfc, 0xff),
                    gutter_bg: RgbaColor(0xf1, 0xf5, 0xf9, 0xff),
                    gutter_border: RgbaColor(0xcb, 0xd5, 0xe1, 0xff),
                    gutter_text: RgbaColor(0x47, 0x55, 0x69, 0xff),
                    keyword: RgbaColor(0x03, 0x69, 0xa1, 0xff),
                    r#type: RgbaColor(0x0f, 0x76, 0x6e, 0xff),
                    function: RgbaColor(0x1d, 0x4e, 0xd8, 0xff),
                    string: RgbaColor(0x15, 0x80, 0x3d, 0xff),
                    number: RgbaColor(0xb4, 0x53, 0x09, 0xff),
                    comment: RgbaColor(0x47, 0x55, 0x69, 0xff),
                    r#macro: RgbaColor(0x7e, 0x22, 0xce, 0xff),
                    punctuation: RgbaColor(0x33, 0x41, 0x55, 0xff),
                    operator: RgbaColor(0x0e, 0x74, 0x90, 0xff),
                    plain: RgbaColor(0x0f, 0x17, 0x2a, 0xff),
                    badge: RgbaColor(0x03, 0x69, 0xa1, 0x35),
                },
                AppColorPreset::ForestEmerald => Self {
                    bg: RgbaColor(0xf2, 0xf9, 0xf5, 0xff),
                    gutter_bg: RgbaColor(0xe5, 0xf2, 0xeb, 0xff),
                    gutter_border: RgbaColor(0xb8, 0xd8, 0xc7, 0xff),
                    gutter_text: RgbaColor(0x2d, 0x5a, 0x43, 0xff),
                    keyword: RgbaColor(0x16, 0x65, 0x34, 0xff),
                    r#type: RgbaColor(0x11, 0x5e, 0x59, 0xff),
                    function: RgbaColor(0x06, 0x5f, 0x46, 0xff),
                    string: RgbaColor(0x9a, 0x34, 0x12, 0xff),
                    number: RgbaColor(0x85, 0x4d, 0x0e, 0xff),
                    comment: RgbaColor(0x3b, 0x5e, 0x4c, 0xff),
                    r#macro: RgbaColor(0x04, 0x78, 0x57, 0xff),
                    punctuation: RgbaColor(0x1f, 0x3b, 0x2e, 0xff),
                    operator: RgbaColor(0x0f, 0x76, 0x6e, 0xff),
                    plain: RgbaColor(0x06, 0x2e, 0x1d, 0xff),
                    badge: RgbaColor(0x16, 0x65, 0x34, 0x35),
                },
                AppColorPreset::NordicSlate => Self {
                    bg: RgbaColor(0xf6, 0xf8, 0xfa, 0xff),
                    gutter_bg: RgbaColor(0xed, 0xf0, 0xf3, 0xff),
                    gutter_border: RgbaColor(0xd0, 0xd7, 0xde, 0xff),
                    gutter_text: RgbaColor(0x48, 0x4f, 0x58, 0xff),
                    keyword: RgbaColor(0xcf, 0x22, 0x2e, 0xff),
                    r#type: RgbaColor(0x05, 0x50, 0xae, 0xff),
                    function: RgbaColor(0x82, 0x50, 0xdf, 0xff),
                    string: RgbaColor(0x0a, 0x30, 0x69, 0xff),
                    number: RgbaColor(0x95, 0x38, 0x00, 0xff),
                    comment: RgbaColor(0x57, 0x60, 0x6a, 0xff),
                    r#macro: RgbaColor(0x11, 0x63, 0x29, 0xff),
                    punctuation: RgbaColor(0x24, 0x29, 0x2f, 0xff),
                    operator: RgbaColor(0x05, 0x50, 0xae, 0xff),
                    plain: RgbaColor(0x1f, 0x23, 0x28, 0xff),
                    badge: RgbaColor(0x05, 0x50, 0xae, 0x35),
                },
                AppColorPreset::SunsetAmber => Self {
                    bg: RgbaColor(0xfd, 0xf6, 0xf3, 0xff),
                    gutter_bg: RgbaColor(0xfa, 0xeb, 0xe4, 0xff),
                    gutter_border: RgbaColor(0xee, 0xd0, 0xc3, 0xff),
                    gutter_text: RgbaColor(0x6d, 0x4c, 0x41, 0xff),
                    keyword: RgbaColor(0xb5, 0x30, 0x08, 0xff),
                    r#type: RgbaColor(0xb7, 0x1c, 0x1c, 0xff),
                    function: RgbaColor(0xb5, 0x30, 0x08, 0xff),
                    string: RgbaColor(0x33, 0x69, 0x1e, 0xff),
                    number: RgbaColor(0xa2, 0x1b, 0x00, 0xff),
                    comment: RgbaColor(0x6d, 0x4c, 0x41, 0xff),
                    r#macro: RgbaColor(0x7b, 0x1f, 0xa2, 0xff),
                    punctuation: RgbaColor(0x3e, 0x27, 0x23, 0xff),
                    operator: RgbaColor(0xb5, 0x30, 0x08, 0xff),
                    plain: RgbaColor(0x27, 0x15, 0x11, 0xff),
                    badge: RgbaColor(0xb5, 0x30, 0x08, 0x35),
                },
                AppColorPreset::RoyalPurple => Self {
                    bg: RgbaColor(0xf9, 0xf5, 0xfc, 0xff),
                    gutter_bg: RgbaColor(0xee, 0xe4, 0xf8, 0xff),
                    gutter_border: RgbaColor(0xd7, 0xc2, 0xec, 0xff),
                    gutter_text: RgbaColor(0x55, 0x3c, 0x73, 0xff),
                    keyword: RgbaColor(0x4a, 0x14, 0x8c, 0xff),
                    r#type: RgbaColor(0x31, 0x1b, 0x92, 0xff),
                    function: RgbaColor(0x6a, 0x1b, 0x9a, 0xff),
                    string: RgbaColor(0x00, 0x69, 0x5c, 0xff),
                    number: RgbaColor(0xb5, 0x30, 0x08, 0xff),
                    comment: RgbaColor(0x5c, 0x47, 0x6e, 0xff),
                    r#macro: RgbaColor(0x88, 0x0e, 0x4f, 0xff),
                    punctuation: RgbaColor(0x3c, 0x18, 0x54, 0xff),
                    operator: RgbaColor(0x6a, 0x1b, 0x9a, 0xff),
                    plain: RgbaColor(0x21, 0x09, 0x36, 0xff),
                    badge: RgbaColor(0x4a, 0x14, 0x8c, 0x35),
                },
                AppColorPreset::HighContrastMono => Self {
                    bg: RgbaColor(0xff, 0xff, 0xff, 0xff),
                    gutter_bg: RgbaColor(0xf2, 0xf2, 0xf2, 0xff),
                    gutter_border: RgbaColor(0x00, 0x00, 0x00, 0xff),
                    gutter_text: RgbaColor(0x22, 0x22, 0x22, 0xff),
                    keyword: RgbaColor(0x00, 0x00, 0xcc, 0xff),
                    r#type: RgbaColor(0x00, 0x55, 0x00, 0xff),
                    function: RgbaColor(0x66, 0x00, 0x66, 0xff),
                    string: RgbaColor(0x88, 0x00, 0x00, 0xff),
                    number: RgbaColor(0x77, 0x33, 0x00, 0xff),
                    comment: RgbaColor(0x44, 0x44, 0x44, 0xff),
                    r#macro: RgbaColor(0x99, 0x00, 0x00, 0xff),
                    punctuation: RgbaColor(0x00, 0x00, 0x00, 0xff),
                    operator: RgbaColor(0x00, 0x00, 0x99, 0xff),
                    plain: RgbaColor(0x00, 0x00, 0x00, 0xff),
                    badge: RgbaColor(0x00, 0x00, 0x00, 0x40),
                },
            }
        }
    }
}

impl SyntaxKind {
    pub fn resolve_color(&self, palette: &DrmCodePalette) -> RgbaColor {
        match self {
            SyntaxKind::Keyword => palette.keyword,
            SyntaxKind::Type => palette.r#type,
            SyntaxKind::Function => palette.function,
            SyntaxKind::Comment => palette.comment,
            SyntaxKind::StringLiteral => palette.string,
            SyntaxKind::Number => palette.number,
            SyntaxKind::Macro => palette.r#macro,
            SyntaxKind::Punctuation => palette.punctuation,
            SyntaxKind::Operator => palette.operator,
            SyntaxKind::Plain => palette.plain,
        }
    }

    pub fn color(&self) -> RgbaColor {
        let palette = DrmCodePalette::for_preset(None, true);
        self.resolve_color(&palette)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

pub fn tokenize_code_lines<'a>(lines: &[&'a str]) -> Vec<Vec<SyntaxSpan<'a>>> {
    let mut in_block_comment = false;
    lines
        .iter()
        .map(|line| tokenize_line_with_state(line, &mut in_block_comment))
        .collect()
}

pub fn tokenize_line(line: &str) -> Vec<SyntaxSpan<'_>> {
    let mut in_block_comment = false;
    tokenize_line_with_state(line, &mut in_block_comment)
}

/// Fast zero-allocation state scanner for lines preceding the visible viewport (`0..start_line`).
///
/// Scans raw UTF-8 bytes directly without allocating `Vec<char>` or `Vec<SyntaxSpan>`, while
/// respecting line comments, string literals, raw string literals, and byte/char literals.
#[inline]
pub fn advance_block_comment_state(line: &str, in_block_comment: &mut bool) {
    if *in_block_comment {
        if !line.contains("*/") {
            return;
        }
    } else if !line.contains("/*") {
        return;
    }

    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if *in_block_comment {
            if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            break;
        }

        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            *in_block_comment = true;
            i += 2;
            continue;
        }

        let at_token_boundary = if i == 0 {
            true
        } else if bytes[i - 1].is_ascii() {
            !(bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'\'')
        } else if bytes[i].is_ascii() {
            !line[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric())
        } else {
            false
        };

        if at_token_boundary
            && (bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'r'))
        {
            let r_idx = if bytes[i] == b'b' { i + 1 } else { i };
            let mut hash_end = r_idx + 1;
            while hash_end < len && bytes[hash_end] == b'#' {
                hash_end += 1;
            }
            if hash_end < len && bytes[hash_end] == b'"' {
                let hash_count = hash_end - (r_idx + 1);
                i = hash_end + 1;
                while i < len {
                    if bytes[i] == b'"' {
                        let hashes_match = i + hash_count < len
                            && (0..hash_count).all(|h| bytes[i + 1 + h] == b'#');
                        if hashes_match {
                            i += 1 + hash_count;
                            break;
                        }
                    }
                    i += 1;
                }
                continue;
            }
        }

        if bytes[i] == b'"'
            || (at_token_boundary && bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'"')
        {
            i += if bytes[i] == b'b' { 2 } else { 1 };
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        if bytes[i] == b'\''
            || (at_token_boundary && bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'\'')
        {
            let q = if bytes[i] == b'b' { i + 1 } else { i };
            if let Some(ch) = line[q + 1..].chars().next() {
                let ch_len = ch.len_utf8();
                let close_quote_idx = q + 1 + ch_len;
                if ch != '\\'
                    && ch != '\''
                    && close_quote_idx < len
                    && bytes[close_quote_idx] == b'\''
                {
                    i = close_quote_idx + 1;
                    continue;
                } else if ch == '\\' {
                    if let Some(esc_ch) = line[q + 2..].chars().next() {
                        let after_esc = q + 2 + esc_ch.len_utf8();
                        if esc_ch == 'x' || esc_ch == 'u' {
                            let max_end = len.min(after_esc + 9);
                            if let Some(close_idx) = (after_esc..max_end)
                                .find(|&idx| bytes[idx] == b'\'')
                                .filter(|&close_idx| {
                                    close_idx > after_esc
                                        && bytes[after_esc..close_idx].iter().all(|b| {
                                            b.is_ascii_hexdigit()
                                                || *b == b'{'
                                                || *b == b'}'
                                                || *b == b'_'
                                        })
                                })
                            {
                                i = close_idx + 1;
                                continue;
                            }
                        } else if after_esc < len && bytes[after_esc] == b'\'' {
                            i = after_esc + 1;
                            continue;
                        }
                    }
                }
            }
        }

        i += 1;
    }
}

pub fn tokenize_line_with_state<'a>(
    line: &'a str,
    in_block_comment: &mut bool,
) -> Vec<SyntaxSpan<'a>> {
    let mut spans = Vec::new();
    if line.is_empty() {
        return spans;
    }
    let is_ascii = line.is_ascii();
    let chars: Vec<char> = line.chars().collect();
    let len = chars.len();
    let mut i = 0;

    let byte_indices: Vec<usize> = if is_ascii {
        Vec::new()
    } else {
        line.char_indices().map(|(idx, _)| idx).collect()
    };
    let get_slice = |start_char: usize, end_char: usize| -> &'a str {
        if is_ascii {
            let start_byte = start_char.min(line.len());
            let end_byte = end_char.min(line.len());
            &line[start_byte..end_byte]
        } else {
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
        }
    };

    while i < len {
        // Active multi-line block comment continuation
        if *in_block_comment {
            let start = i;
            let mut closed = false;
            while i < len {
                if chars[i] == '*' && i + 1 < len && chars[i + 1] == '/' {
                    i += 2;
                    *in_block_comment = false;
                    closed = true;
                    break;
                }
                i += 1;
            }
            spans.push(SyntaxSpan {
                text: get_slice(start, i),
                kind: SyntaxKind::Comment,
            });
            if !closed {
                break;
            }
            continue;
        }

        // Line comment
        if chars[i] == '/' && i + 1 < len && chars[i + 1] == '/' {
            spans.push(SyntaxSpan {
                text: get_slice(i, len),
                kind: SyntaxKind::Comment,
            });
            break;
        }

        // Block comment start `/* ... */`
        if chars[i] == '/' && i + 1 < len && chars[i + 1] == '*' {
            let start = i;
            i += 2;
            *in_block_comment = true;
            while i < len {
                if chars[i] == '*' && i + 1 < len && chars[i + 1] == '/' {
                    i += 2;
                    *in_block_comment = false;
                    break;
                }
                i += 1;
            }
            spans.push(SyntaxSpan {
                text: get_slice(start, i),
                kind: SyntaxKind::Comment,
            });
            continue;
        }

        let at_token_boundary = i == 0
            || !(chars[i - 1].is_alphanumeric()
                || chars[i - 1] == '_'
                || chars[i - 1] == '\'');

        // Rust raw string literal `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`
        if at_token_boundary
            && (chars[i] == 'r' || (chars[i] == 'b' && i + 1 < len && chars[i + 1] == 'r'))
        {
            let start = i;
            let r_idx = if chars[i] == 'b' { i + 1 } else { i };
            let mut hash_end = r_idx + 1;
            while hash_end < len && chars[hash_end] == '#' {
                hash_end += 1;
            }
            if hash_end < len && chars[hash_end] == '"' {
                let hash_count = hash_end - (r_idx + 1);
                i = hash_end + 1;
                while i < len {
                    if chars[i] == '"' {
                        let hashes_match = i + hash_count < len
                            && (0..hash_count).all(|h| chars[i + 1 + h] == '#');
                        if hashes_match {
                            i += 1 + hash_count;
                            break;
                        }
                    }
                    i += 1;
                }
                spans.push(SyntaxSpan {
                    text: get_slice(start, i),
                    kind: SyntaxKind::StringLiteral,
                });
                continue;
            }
        }

        // String literal `"..."` or byte string literal `b"..."`
        if chars[i] == '"'
            || (at_token_boundary && chars[i] == 'b' && i + 1 < len && chars[i + 1] == '"')
        {
            let start = i;
            i += if chars[i] == 'b' { 2 } else { 1 };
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

        // Byte char literal `b'x'`, `b'\n'`, `b'\x7f'`
        if at_token_boundary && chars[i] == 'b' && i + 1 < len && chars[i + 1] == '\'' {
            let q = i + 1;
            let char_end = if q + 2 < len
                && chars[q + 1] != '\\'
                && chars[q + 1] != '\''
                && chars[q + 2] == '\''
            {
                Some(q + 3)
            } else if q + 3 < len && chars[q + 1] == '\\' {
                if chars[q + 2] == 'x' || chars[q + 2] == 'u' {
                    let max_end = len.min(q + 12);
                    ((q + 3)..max_end)
                        .find(|&idx| chars[idx] == '\'')
                        .filter(|&close_idx| {
                            close_idx > q + 3
                                && chars[(q + 3)..close_idx].iter().all(|c| {
                                    c.is_ascii_hexdigit() || *c == '{' || *c == '}' || *c == '_'
                                })
                        })
                        .map(|close_idx| close_idx + 1)
                } else if chars[q + 3] == '\'' {
                    Some(q + 4)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(end) = char_end {
                spans.push(SyntaxSpan {
                    text: get_slice(i, end),
                    kind: SyntaxKind::StringLiteral,
                });
                i = end;
                continue;
            }
        }

        // Char literal (single char `'x'` or escape `'\\''`, `'\n'`, `'\x7f'`, `'\u{1F600}'`) or Rust lifetime (`'a`, `'static`)
        if chars[i] == '\'' {
            let char_end = if i + 2 < len
                && chars[i + 1] != '\\'
                && chars[i + 1] != '\''
                && chars[i + 2] == '\''
            {
                Some(i + 3)
            } else if i + 3 < len && chars[i + 1] == '\\' {
                if chars[i + 2] == 'x' || chars[i + 2] == 'u' {
                    let max_end = len.min(i + 12);
                    ((i + 3)..max_end)
                        .find(|&idx| chars[idx] == '\'')
                        .filter(|&close_idx| {
                            close_idx > i + 3
                                && chars[(i + 3)..close_idx].iter().all(|c| {
                                    c.is_ascii_hexdigit() || *c == '{' || *c == '}' || *c == '_'
                                })
                        })
                        .map(|close_idx| close_idx + 1)
                } else if chars[i + 3] == '\'' {
                    Some(i + 4)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(end) = char_end {
                spans.push(SyntaxSpan {
                    text: get_slice(i, end),
                    kind: SyntaxKind::StringLiteral,
                });
                i = end;
                continue;
            }
            if i + 1 < len && (chars[i + 1].is_alphabetic() || chars[i + 1] == '_') {
                let start = i;
                i += 2;
                while i < len && (chars[i].is_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let lifetime = get_slice(start, i);
                let kind = if lifetime == "'static" {
                    SyntaxKind::Keyword
                } else {
                    SyntaxKind::Type
                };
                spans.push(SyntaxSpan {
                    text: lifetime,
                    kind,
                });
                continue;
            }
        }

        // Number literal
        if chars[i].is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len
                && (chars[i].is_ascii_alphanumeric()
                    || chars[i] == '_'
                    || (chars[i] == '.' && i + 1 < len && chars[i + 1].is_ascii_digit()))
            {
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
            if c == ' ' || c == '\t' {
                while i < len && (chars[i] == ' ' || chars[i] == '\t') {
                    i += 1;
                }
            }
            spans.push(SyntaxSpan {
                text: get_slice(start, i),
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

    #[test]
    fn test_drm_code_palette_all_presets_and_modes() {
        let presets = [
            AppColorPreset::OceanBlue,
            AppColorPreset::ForestEmerald,
            AppColorPreset::NordicSlate,
            AppColorPreset::SunsetAmber,
            AppColorPreset::RoyalPurple,
            AppColorPreset::HighContrastMono,
        ];

        for preset in presets {
            for is_dark in [true, false] {
                let palette = DrmCodePalette::for_preset(Some(preset), is_dark);
                // Background and gutter background must be distinct or harmonized
                assert_ne!(palette.bg, palette.gutter_border);

                // Every syntax token and gutter text must have >= 4.5:1 WCAG AA contrast
                let checks = [
                    ("plain", palette.plain, palette.bg),
                    ("keyword", palette.keyword, palette.bg),
                    ("type", palette.r#type, palette.bg),
                    ("function", palette.function, palette.bg),
                    ("string", palette.string, palette.bg),
                    ("number", palette.number, palette.bg),
                    ("comment", palette.comment, palette.bg),
                    ("macro", palette.r#macro, palette.bg),
                    ("punctuation", palette.punctuation, palette.bg),
                    ("operator", palette.operator, palette.bg),
                    ("gutter_text vs bg", palette.gutter_text, palette.bg),
                    ("gutter_text vs gutter_bg", palette.gutter_text, palette.gutter_bg),
                ];
                for (name, fg, bg) in checks {
                    let ratio = fg.contrast_ratio(&bg);
                    assert!(
                        ratio >= 4.5,
                        "Preset {:?} (dark={}) {} contrast {:.2} below WCAG AA threshold 4.5",
                        preset,
                        is_dark,
                        name,
                        ratio
                    );
                }

                // Verify SyntaxKind resolves correctly
                assert_eq!(SyntaxKind::Keyword.resolve_color(&palette), palette.keyword);
                assert_eq!(SyntaxKind::Type.resolve_color(&palette), palette.r#type);
                assert_eq!(SyntaxKind::Function.resolve_color(&palette), palette.function);
                assert_eq!(SyntaxKind::Comment.resolve_color(&palette), palette.comment);
            }
        }
    }

    #[test]
    fn test_block_comments_raw_strings_and_lifetimes() {
        // Multi-line block comments and inline block comments
        let code = "let x = /* inline comment */ 42;\n/* start block\nstill in block\nend block */ let y = 99;";
        let lines: Vec<&str> = code.lines().collect();
        let line_spans = tokenize_code_lines(&lines);
        assert_eq!(line_spans.len(), 4);
        assert!(line_spans[0]
            .iter()
            .any(|s| s.text == "/* inline comment */" && s.kind == SyntaxKind::Comment));
        assert!(line_spans[0]
            .iter()
            .any(|s| s.text == "42" && s.kind == SyntaxKind::Number));
        assert_eq!(line_spans[1].len(), 1);
        assert_eq!(line_spans[1][0].kind, SyntaxKind::Comment);
        assert_eq!(line_spans[2].len(), 1);
        assert_eq!(line_spans[2][0].kind, SyntaxKind::Comment);
        assert!(line_spans[3]
            .iter()
            .any(|s| s.text == "end block */" && s.kind == SyntaxKind::Comment));
        assert!(line_spans[3]
            .iter()
            .any(|s| s.text == "99" && s.kind == SyntaxKind::Number));

        // Raw strings: r"...", r#"..."#, br#"..."#
        let raw_line = "let a = r\"raw\\n\"; let b = r#\"has \"quotes\" inside\"#; let c = br#\"bytes\"#;";
        let raw_spans = tokenize_line(raw_line);
        let str_spans: Vec<_> = raw_spans
            .iter()
            .filter(|s| s.kind == SyntaxKind::StringLiteral)
            .collect();
        assert_eq!(str_spans.len(), 3);
        assert_eq!(str_spans[0].text, "r\"raw\\n\"");
        assert_eq!(str_spans[1].text, "r#\"has \"quotes\" inside\"#");
        assert_eq!(str_spans[2].text, "br#\"bytes\"#");

        // Multiple lifetimes on a single line must not pair into a giant string literal
        let lt_line = "pub fn borrow<'a, 'b>(first: &'a str, second: &'b str) -> &'static str";
        let lt_spans = tokenize_line(lt_line);
        assert!(
            lt_spans.iter().all(|s| s.kind != SyntaxKind::StringLiteral),
            "Lifetimes must not be tokenized as StringLiteral: {:?}",
            lt_spans
        );
        let kw_lt: Vec<_> = lt_spans
            .iter()
            .filter(|s| {
                (s.kind == SyntaxKind::Type || s.kind == SyntaxKind::Keyword)
                    && s.text.starts_with('\'')
            })
            .map(|s| s.text)
            .collect();
        assert_eq!(kw_lt, vec!["'a", "'b", "'a", "'b", "'static"]);
    }

    #[test]
    fn test_high_contrast_mono_achieves_maximum_contrast() {
        let dark_mono = DrmCodePalette::for_preset(Some(AppColorPreset::HighContrastMono), true);
        let light_mono = DrmCodePalette::for_preset(Some(AppColorPreset::HighContrastMono), false);

        assert_eq!(dark_mono.bg, RgbaColor(0, 0, 0, 255));
        assert_eq!(dark_mono.plain, RgbaColor(255, 255, 255, 255));
        assert!((dark_mono.plain.contrast_ratio(&dark_mono.bg) - 21.0).abs() < 0.1);

        assert_eq!(light_mono.bg, RgbaColor(255, 255, 255, 255));
        assert_eq!(light_mono.plain, RgbaColor(0, 0, 0, 255));
        assert!((light_mono.plain.contrast_ratio(&light_mono.bg) - 21.0).abs() < 0.1);
    }

    #[test]
    fn test_syntax_kind_color_and_escaped_tokens() {
        assert_eq!(SyntaxKind::Keyword.color(), SyntaxKind::Keyword.resolve_color(&DrmCodePalette::for_preset(None, true)));
        assert_eq!(SyntaxKind::StringLiteral.color(), SyntaxKind::StringLiteral.resolve_color(&DrmCodePalette::for_preset(None, true)));

        // Escaped string
        let spans_str = tokenize_line("let s = \"hello \\\"world\\\" end\";");
        let str_span = spans_str.iter().find(|s| s.kind == SyntaxKind::StringLiteral).expect("string literal found");
        assert_eq!(str_span.text, "\"hello \\\"world\\\" end\"");

        // Char literals (single, escaped quote, hex escape, unicode escape)
        let spans_char = tokenize_line("let c = 'x'; let esc = '\\''; let hx = '\\x7f'; let uni = '\\u{1F600}';");
        let char_spans: Vec<_> = spans_char.iter().filter(|s| s.kind == SyntaxKind::StringLiteral).collect();
        assert_eq!(char_spans.len(), 4);
        assert_eq!(char_spans[0].text, "'x'");
        assert_eq!(char_spans[1].text, "'\\''");
        assert_eq!(char_spans[2].text, "'\\x7f'");
        assert_eq!(char_spans[3].text, "'\\u{1F600}'");

        // Unclosed char escape must not swallow the rest of the line
        let spans_unclosed = tokenize_line("let bad = '\\'; let good = 'y';");
        let unclosed_lits: Vec<_> = spans_unclosed.iter().filter(|s| s.kind == SyntaxKind::StringLiteral).collect();
        assert_eq!(unclosed_lits.len(), 1);
        assert_eq!(unclosed_lits[0].text, "'y'");

        // Malformed single-character escapes with trailing hex/brace characters ('\n123', b'\t{0}', '\x', '\u')
        // must not be accepted as valid char literals.
        let malformed = tokenize_line("let a = '\\n123'; let b = b'\\t{0}'; let ok = '\\x7f'; let ok2 = '\\n';");
        let malformed_lits: Vec<_> = malformed
            .iter()
            .filter(|s| s.kind == SyntaxKind::StringLiteral)
            .map(|s| s.text)
            .collect();
        assert_eq!(malformed_lits, vec!["'\\x7f'", "'\\n'"]);
    }

    #[test]
    fn test_byte_literals_token_boundaries_and_fast_block_comment_scanner() {
        // Byte string and byte char literals must tokenize as StringLiteral
        let byte_line = "let bs = b\"hello /* not comment */\"; let bc = b'x'; let be = b'\\x7f';";
        let spans = tokenize_line(byte_line);
        let str_spans: Vec<_> = spans
            .iter()
            .filter(|s| s.kind == SyntaxKind::StringLiteral)
            .map(|s| s.text)
            .collect();
        assert_eq!(
            str_spans,
            vec!["b\"hello /* not comment */\"", "b'x'", "b'\\x7f'"]
        );

        // An identifier ending in 'r' or 'br' followed by a string must not swallow the identifier as a raw string prefix
        let ident_line = "foo_r\"quoted\"; bar_br\"also_quoted\";";
        let ident_spans = tokenize_line(ident_line);
        assert!(ident_spans
            .iter()
            .any(|s| s.text == "foo_r" && s.kind == SyntaxKind::Plain));
        assert!(ident_spans
            .iter()
            .any(|s| s.text == "\"quoted\"" && s.kind == SyntaxKind::StringLiteral));

        // Range operators (0..16, 0..frames, 0..r#"a"#) and method calls on integer literals (0.max(1))
        // must not consume '.' into the number token unless followed by an ASCII digit.
        let range_line = "for i in 0..16 { let m = 0.max(1); let f = 3.14; let r = 0..frames; }";
        let range_spans = tokenize_line(range_line);
        let num_texts: Vec<_> = range_spans
            .iter()
            .filter(|s| s.kind == SyntaxKind::Number)
            .map(|s| s.text)
            .collect();
        assert_eq!(num_texts, vec!["0", "16", "0", "1", "3.14", "0"]);
        assert!(range_spans
            .iter()
            .any(|s| s.text == "max" && s.kind == SyntaxKind::Plain));
        assert!(range_spans
            .iter()
            .any(|s| s.text == "frames" && s.kind == SyntaxKind::Plain));

        // Verify zero-allocation advance_block_comment_state matches full tokenizer across tricky lines
        let tricky_lines = [
            "let a = \"/* not a comment\";",
            "let b = b\"/* not a byte string comment\";",
            "let c = r#\"/* not a raw string comment\"#;",
            "let d = br#\"/* not a raw byte comment\"#;",
            "// line comment with /* open block",
            "/* real multi-line block comment start",
            "inside block comment with \"*/\" in quotes that still closes block comment",
            "let after = /* inline */ 123; /* open again",
            "still open */ let done = b'\\n';",
            "fn life<'r>() { let _ = 'r#\"not_raw\" /* open comment after lifetime;",
            "still in comment after 'r lifetime */ let _ = 'b\"str\";",
            "match c { 'é' | '\"' => \"/* not a comment\", '•' | '🦀' => \"*/\", _ => \"\" }",
            "let cafér = \"/* not a raw string */\"; /* open after utf8 ident",
            "close after utf8 ident */ let 'ér#\"not_raw\" = 1; /* open again",
            "close again */",
            "let rng = 0..r#\"a\" /* raw string after range must not open block comment \"#;",
        ];
        let mut state_fast = false;
        let mut state_full = false;
        for line in tricky_lines {
            advance_block_comment_state(line, &mut state_fast);
            let _ = tokenize_line_with_state(line, &mut state_full);
            assert_eq!(
                state_fast, state_full,
                "Block comment state mismatch on line: {line}"
            );
        }
    }
}
