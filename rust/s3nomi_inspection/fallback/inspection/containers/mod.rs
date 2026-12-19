//! Uniform `ContainerVerdict` contract and structural ciphertext extractors for encrypted containers.

use std::borrow::Cow;

pub(in crate::gateway::inspection) mod archives;
pub(in crate::gateway::inspection) mod envelopes;
pub(in crate::gateway::inspection) mod office_cms;
pub(in crate::gateway::inspection) mod pdf;

/// Uniform classification result returned by structural container inspectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::gateway::inspection) enum ContainerVerdict<'a> {
    /// Input does not match this container format (or is an unencrypted variant deferred to generic MIME detection).
    NotMatched,
    /// Input matches this container's magic signature and is structurally unencrypted with a canonical format label.
    Unencrypted(&'static str),
    /// Input is an encrypted container header whose inner ciphertext stream is truncated/absent
    /// (suppressing unencrypted format detection without yielding an extracted ciphertext slice).
    EncryptedHeaderOnly,
    /// Input is a verified encrypted container with extracted inner ciphertext bytes for Shannon entropy evaluation.
    EncryptedPayload(Cow<'a, [u8]>),
}

impl<'a> ContainerVerdict<'a> {
    /// Returns the extracted inner ciphertext payload when `self` is [`Self::EncryptedPayload`].
    #[inline]
    pub(in crate::gateway::inspection) fn into_payload(
        self,
    ) -> Option<Cow<'a, [u8]>> {
        match self {
            Self::EncryptedPayload(payload) => Some(payload),
            Self::NotMatched
            | Self::Unencrypted(_)
            | Self::EncryptedHeaderOnly => None,
        }
    }

    /// Returns `true` if the container was positively identified as encrypted (`EncryptedHeaderOnly` or `EncryptedPayload`).
    #[inline]
    pub(in crate::gateway::inspection) fn is_encrypted(&self) -> bool {
        matches!(self, Self::EncryptedHeaderOnly | Self::EncryptedPayload(_))
    }
}

/// Returns `true` if `haystack` contains `needle` as a contiguous subslice.
pub(in crate::gateway::inspection) fn contains_subslice(
    haystack: &[u8],
    needle: &[u8],
) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Returns the starting byte offset of the first occurrence of `needle` in `haystack`.
pub(in crate::gateway::inspection) fn find_subslice(
    haystack: &[u8],
    needle: &[u8],
) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        None
    } else {
        haystack.windows(needle.len()).position(|w| w == needle)
    }
}

/// Dispatches `slice` across all supported encrypted container formats under the unified [`ContainerVerdict`] contract.
pub(in crate::gateway::inspection) fn inspect_container(
    slice: &[u8],
) -> ContainerVerdict<'_> {
    if slice.len() < 10 {
        return ContainerVerdict::NotMatched;
    }
    if pdf::starts_with_pdf_magic(slice) {
        return pdf::inspect_pdf_container(slice);
    }
    let verdict = match slice[0] {
        0x37 => archives::inspect_7z_container(slice),
        b'R' => archives::inspect_rar_container(slice),
        0xD0 => office_cms::inspect_ole2_container(slice),
        0x50 => archives::inspect_zip_container(slice),
        0x30 => office_cms::inspect_cms_container(slice),
        _ => ContainerVerdict::NotMatched,
    };
    if verdict != ContainerVerdict::NotMatched {
        verdict
    } else {
        envelopes::inspect_envelope_container(slice)
    }
}

/// Returns `true` if `slice` is a verified encrypted RAR, OLE2, DER PKCS#7/CMS, or envelope container.
pub(in crate::gateway::inspection) fn has_encrypted_secondary_container(
    slice: &[u8],
) -> bool {
    archives::inspect_rar_container(slice).is_encrypted()
        || office_cms::inspect_ole2_container(slice).is_encrypted()
        || office_cms::inspect_cms_container(slice).is_encrypted()
        || envelopes::inspect_envelope_container(slice).is_encrypted()
}

/// Extracts the inner ciphertext payload from known encrypted container formats (PDF, 7z, RAR, OLE2, ZIP, CMS, age).
pub fn extract_encrypted_container_payload(
    slice: &[u8],
) -> Option<Cow<'_, [u8]>> {
    inspect_container(slice).into_payload()
}

/// Scans an XML metadata buffer (`META-INF/*.xml` or PDF `/Metadata /XML`) for any embedded non-XML
/// binary magic signature, advancing past leading `<?xml version=` matches so an opening XML prolog
/// cannot short-circuit interior magic detection.
pub(in crate::gateway::inspection) fn find_non_xml_interior_magic(
    mut data: &[u8],
) -> Option<&'static str> {
    while data.len() >= 16 {
        match super::signatures::scan_interior_unaligned_magics(data, &[]) {
            Some("text/xml" | "application/xml") => {
                if let Some(pos) = find_subslice(data, b"<?xml version=") {
                    data = &data[pos + 14..];
                } else {
                    data = &data[1..];
                }
            }
            Some(fmt) => return Some(fmt),
            None => return None,
        }
    }
    None
}
