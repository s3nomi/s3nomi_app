//! Zero-dependency no-op `#[frb(...)]` proc-macro stub used when building
//! `rust_lib_s3nomi_app` with `default-features = false` (pure-Rust `s3nomi-cli`
//! builds without `flutter_rust_bridge` or `allo-isolate`).

use proc_macro::{Delimiter, TokenStream, TokenTree};

/// Strips nested `#[frb(...)]` and `#[flutter_rust_bridge::frb(...)]` helper attributes
/// (such as `#[frb(default = false)]` on struct fields) while preserving all other tokens
/// and attributes verbatim.
fn strip_nested_frb_attributes(tokens: TokenStream) -> TokenStream {
    let mut iter = tokens.into_iter().peekable();
    let mut out = TokenStream::new();

    while let Some(tt) = iter.next() {
        if let TokenTree::Punct(ref p) = tt {
            if p.as_char() == '#' {
                if let Some(TokenTree::Group(group)) = iter.peek() {
                    if group.delimiter() == Delimiter::Bracket
                        && is_frb_attr_path(group.stream())
                    {
                        let _ = iter.next();
                        continue;
                    }
                }
            }
        }

        let transformed = match tt {
            TokenTree::Group(group) => {
                let span = group.span();
                let delim = group.delimiter();
                let inner = strip_nested_frb_attributes(group.stream());
                let mut rebuilt = proc_macro::Group::new(delim, inner);
                rebuilt.set_span(span);
                TokenTree::Group(rebuilt)
            }
            other => other,
        };
        out.extend(std::iter::once(transformed));
    }

    out
}

fn is_frb_attr_path(stream: TokenStream) -> bool {
    let mut iter = stream.into_iter();
    let Some(TokenTree::Ident(first)) = iter.next() else {
        return false;
    };
    if first.to_string() == "frb" {
        return true;
    }
    if first.to_string() != "flutter_rust_bridge" {
        return false;
    }
    let Some(TokenTree::Punct(c1)) = iter.next() else {
        return false;
    };
    let Some(TokenTree::Punct(c2)) = iter.next() else {
        return false;
    };
    if c1.as_char() != ':' || c2.as_char() != ':' {
        return false;
    }
    matches!(iter.next(), Some(TokenTree::Ident(id)) if id.to_string() == "frb")
}

/// Zero-cost no-op replacement for `#[flutter_rust_bridge::frb(...)]` when `frb-ffi` is disabled.
#[proc_macro_attribute]
pub fn frb(_attr: TokenStream, item: TokenStream) -> TokenStream {
    strip_nested_frb_attributes(item)
}
