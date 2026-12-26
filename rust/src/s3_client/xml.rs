use super::types::{MultipartUploadPage, MultipartUploadRecord, S3ObjectPage, S3ObjectRecord};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_utils::{
    is_unicode_bidi_control, is_zero_width_spoof_char, normalize_etag, normalize_object_key,
    sanitize_wire_error_text, truncate_utf8_safe_with_suffix, validate_object_key,
    MAX_WIRE_ERROR_TEXT_BYTES, SPOOLED_DATAMAP,
};
use crate::utc_time::{parse_rfc3339_to_epoch_millis, UtcDateTime};

const MAX_ERROR_XML_CODE_ACCUM_BYTES: usize = 2048;
const MAX_ERROR_XML_MSG_ACCUM_BYTES: usize = 4096;
const MAX_RAW_ERROR_XML_FIELD_BYTES: usize = 64 * 1024;
use quick_xml::events::{BytesRef, Event};
use quick_xml::Reader;

/// Structured S3 `<Error><Code>...</Code><Message>...</Message></Error>` payload (`30.6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3XmlError {
    pub code: String,
    pub message: String,
}

/// Maps a standard AWS S3 / s3nomi XML `<Error><Code>` token (plus HTTP status fallback)
/// to its corresponding `S3nomiErrorCode`.
pub(crate) fn classify_s3_xml_error_code(status: u16, s3_code: &str) -> S3nomiErrorCode {
    match s3_code.trim() {
        "NoSuchKey" | "NoSuchBucket" | "NoSuchUpload" | "NotFound" => S3nomiErrorCode::NotFound,
        "SlowDown"
        | "ServiceUnavailable"
        | "Throttling"
        | "ThrottlingException"
        | "RequestLimitExceeded" => S3nomiErrorCode::RateLimited,
        "RequestTimeout" | "RequestTimeoutException" => S3nomiErrorCode::StreamInterrupted,
        "InvalidAccessKeyId"
        | "SignatureDoesNotMatch"
        | "AccessDenied"
        | "AccountProblem"
        | "AllAccessDisabled"
        | "ExpiredToken"
        | "InvalidToken"
        | "AuthorizationHeaderMalformed"
        | "MissingSecurityHeader" => S3nomiErrorCode::AuthFailed,
        // `RequestTimeTooSkewed` is clock drift beyond the SigV4 `15`-minute window, NOT
        // invalid credentials — classify distinctly so users re-sync NTP instead of
        // rotating valid AWS keys (`32.10`).
        "RequestTimeTooSkewed" => S3nomiErrorCode::ClockSkewed,
        "InvalidBucketName" => S3nomiErrorCode::InvalidBucketName,
        "KeyTooLongError" | "InvalidKey" => S3nomiErrorCode::InvalidObjectKey,
        "EntityTooLarge" | "MaxMessageLengthExceeded" => S3nomiErrorCode::ObjectTooLargeForBuffer,
        "BucketAlreadyExists" | "BucketAlreadyOwnedByYou" | "BucketDataMapPolicyConflict" => {
            S3nomiErrorCode::AlreadyExists
        }
        _ => match status {
            401 | 403 => S3nomiErrorCode::AuthFailed,
            404 => S3nomiErrorCode::NotFound,
            408 => S3nomiErrorCode::StreamInterrupted,
            429 | 503 => S3nomiErrorCode::RateLimited,
            _ => S3nomiErrorCode::Internal,
        },
    }
}

fn resolve_xml_general_ref_to_string(r: &BytesRef<'_>, scratch: &mut String) {
    scratch.clear();
    if let Ok(Some(ch)) = r.resolve_char_ref() {
        scratch.push(ch);
    } else if let Some(entity) = quick_xml::escape::resolve_xml_entity(r.as_ref()) {
        scratch.push_str(entity);
    } else {
        scratch.push('&');
        scratch.push_str(r.as_ref());
        scratch.push(';');
    }
}

#[inline]
fn path_eq(path: &[String], expected: &[&str]) -> bool {
    path.len() == expected.len() && path.iter().zip(expected).all(|(a, b)| a == b)
}

#[inline]
fn set_stack_slot(stack: &mut Vec<String>, depth: usize, name: &str) {
    if depth < stack.len() {
        stack[depth].clear();
        stack[depth].push_str(name);
    } else {
        stack.push(name.to_string());
    }
}

trait RootScopedXmlVisitor {
    fn on_unexpected_root(&mut self, found_name: &str, is_empty: bool) -> Result<(), S3nomiError>;
    fn on_start(&mut self, _path: &[String]) {}
    fn on_empty(&mut self, _path: &[String]) {}
    fn target_text_buf(&mut self, _path: &[String]) -> Option<&mut String> {
        None
    }
    fn append_text(&mut self, path: &[String], text: &str) {
        if let Some(buf) = self.target_text_buf(path) {
            if buf.try_reserve(text.len()).is_ok() {
                buf.push_str(text);
            }
        }
    }
    fn on_end(&mut self, _path: &[String]) -> Result<(), S3nomiError> {
        Ok(())
    }
}

/// Shared root-scoped S3 XML event walker (`30.10`).
///
/// Enforces strict root element matching (`expected_root`, ignoring XML namespace prefixes and
/// leading UTF-8 BOMs), rejects stray text/CDATA/entities outside `<expected_root>` or extra
/// elements after `</expected_root>`, reuses a small tag-name stack (`path: &[String]` relative
/// to root) with zero per-item heap churn, and unifies `Text`, `CData`, and `GeneralRef`
/// character/entity unescaping onto a single `target_text_buf` hook.
fn walk_root_scoped_xml<V: RootScopedXmlVisitor>(
    xml: &str,
    op_name: &str,
    expected_root: &str,
    allow_empty_root: bool,
    visitor: &mut V,
) -> Result<(), S3nomiError> {
    let clean_xml = xml.trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(clean_xml);
    reader.config_mut().trim_text(false);

    let mut root_seen = false;
    let mut root_closed = false;
    let mut in_root = false;
    let mut active_depth = 0usize;
    let mut stack: Vec<String> = Vec::with_capacity(6);

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if !in_root {
                    if root_closed {
                        return Err(S3nomiError::internal(format!(
                            "Invalid {op_name} XML: unexpected element after closing </{expected_root}>"
                        )));
                    }
                    if name != expected_root {
                        visitor.on_unexpected_root(name, false)?;
                        return Err(S3nomiError::internal(format!(
                            "Invalid {op_name} XML: expected <{expected_root}> root element, found <{name}>"
                        )));
                    }
                    root_seen = true;
                    in_root = true;
                    active_depth = 0;
                } else {
                    set_stack_slot(&mut stack, active_depth, name);
                    active_depth += 1;
                    visitor.on_start(&stack[..active_depth]);
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if !in_root {
                    if root_closed {
                        return Err(S3nomiError::internal(format!(
                            "Invalid {op_name} XML: unexpected element after closing </{expected_root}>"
                        )));
                    }
                    if name != expected_root {
                        visitor.on_unexpected_root(name, true)?;
                        return Err(S3nomiError::internal(format!(
                            "Invalid {op_name} XML: expected <{expected_root}> root element, found <{name}/>"
                        )));
                    }
                    if !allow_empty_root {
                        return Err(S3nomiError::internal(format!(
                            "Invalid {op_name} XML: empty root <{expected_root}/>"
                        )));
                    }
                    root_seen = true;
                    root_closed = true;
                } else {
                    set_stack_slot(&mut stack, active_depth, name);
                    visitor.on_empty(&stack[..active_depth + 1]);
                }
            }
            Ok(Event::Text(t)) => {
                if !in_root {
                    if !t.xml10_content().trim().is_empty() {
                        return Err(S3nomiError::internal(format!(
                            "Invalid {op_name} XML: unexpected text outside <{expected_root}>"
                        )));
                    }
                } else if active_depth > 0 {
                    visitor.append_text(&stack[..active_depth], &t.xml10_content());
                }
            }
            Ok(Event::CData(c)) => {
                if !in_root {
                    return Err(S3nomiError::internal(format!(
                        "Invalid {op_name} XML: unexpected CDATA outside <{expected_root}>"
                    )));
                } else if active_depth > 0 {
                    visitor.append_text(&stack[..active_depth], &c);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if !in_root {
                    return Err(S3nomiError::internal(format!(
                        "Invalid {op_name} XML: unexpected entity reference outside <{expected_root}>"
                    )));
                } else if active_depth > 0 {
                    let mut ref_buf = String::new();
                    resolve_xml_general_ref_to_string(&r, &mut ref_buf);
                    visitor.append_text(&stack[..active_depth], &ref_buf);
                }
            }
            Ok(Event::End(_)) => {
                if active_depth == 0 {
                    in_root = false;
                    root_closed = true;
                } else {
                    visitor.on_end(&stack[..active_depth])?;
                    active_depth -= 1;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(S3nomiError::internal(format!("Invalid {op_name} XML: {e}")));
            }
            _ => {}
        }
    }

    if !root_seen || !root_closed || in_root || active_depth != 0 {
        return Err(S3nomiError::internal(format!(
            "Invalid {op_name} XML: missing or unclosed <{expected_root}> root element"
        )));
    }
    Ok(())
}

/// Parses an S3 XML `<Error>` response body strictly at root depth (`<Error>` -> direct children
/// `<Code>` and `<Message>`), returning `None` if `xml` is not a well-formed `<Error>` document
/// with a non-empty `<Code>`.
pub fn parse_s3_error_xml(xml: &str) -> Option<S3XmlError> {
    let trimmed = xml.trim_start_matches('\u{feff}').trim();
    if !trimmed.starts_with('<') {
        return None;
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum XmlEscState {
        Normal,
        Esc,
        EscIntermediate,
        Csi,
        StringEsc,
        StringEscGot1B,
    }

    fn append_sanitized_streaming(
        buf: &mut String,
        raw_seen: &mut usize,
        esc_state: &mut XmlEscState,
        max_visible_bytes: usize,
        chunk: &str,
    ) {
        if *raw_seen >= MAX_RAW_ERROR_XML_FIELD_BYTES || buf.len() >= max_visible_bytes {
            return;
        }
        for ch in chunk.chars() {
            let next_raw = raw_seen.saturating_add(ch.len_utf8());
            *raw_seen = next_raw;
            if next_raw > MAX_RAW_ERROR_XML_FIELD_BYTES || buf.len() >= max_visible_bytes {
                break;
            }
            let mut reprocess = false;
            match *esc_state {
                XmlEscState::Normal => {}
                XmlEscState::Esc => {
                    match ch {
                        '[' => *esc_state = XmlEscState::Csi,
                        ']' | 'P' | 'X' | '^' | '_' => *esc_state = XmlEscState::StringEsc,
                        ' '..='/' => *esc_state = XmlEscState::EscIntermediate,
                        '0'..='~' => *esc_state = XmlEscState::Normal,
                        _ => {
                            *esc_state = XmlEscState::Normal;
                            reprocess = true;
                        }
                    }
                    if !reprocess {
                        continue;
                    }
                }
                XmlEscState::EscIntermediate => {
                    if matches!(ch, ' '..='/') {
                        continue;
                    }
                    *esc_state = XmlEscState::Normal;
                    if matches!(ch, '0'..='~') {
                        continue;
                    }
                }
                XmlEscState::Csi => {
                    if matches!(ch, '\u{0020}'..='\u{003F}') {
                        continue;
                    }
                    *esc_state = XmlEscState::Normal;
                    if matches!(ch, '\u{0040}'..='\u{007E}') {
                        continue;
                    }
                }
                XmlEscState::StringEsc => {
                    match ch {
                        '\x07' | '\x18' | '\x1A' | '\u{009C}' => *esc_state = XmlEscState::Normal,
                        '\r' | '\n' => {
                            *esc_state = XmlEscState::Normal;
                            if buf.as_bytes().last() != Some(&b' ')
                                && buf.len() < max_visible_bytes
                                && buf.try_reserve(1).is_ok()
                            {
                                buf.push(' ');
                            }
                        }
                        '\x1B' => *esc_state = XmlEscState::StringEscGot1B,
                        _ => {}
                    }
                    continue;
                }
                XmlEscState::StringEscGot1B => {
                    if ch == '\\' {
                        *esc_state = XmlEscState::Normal;
                        continue;
                    }
                    match ch {
                        '[' => {
                            *esc_state = XmlEscState::Csi;
                            continue;
                        }
                        ']' | 'P' | 'X' | '^' | '_' => {
                            *esc_state = XmlEscState::StringEsc;
                            continue;
                        }
                        ' '..='/' => {
                            *esc_state = XmlEscState::EscIntermediate;
                            continue;
                        }
                        '0'..='~' => {
                            *esc_state = XmlEscState::Normal;
                            continue;
                        }
                        '\x1B' => {
                            *esc_state = XmlEscState::Esc;
                            continue;
                        }
                        _ => *esc_state = XmlEscState::Normal,
                    }
                }
            }

            match ch {
                '\x1B' => *esc_state = XmlEscState::Esc,
                '\u{009B}' => *esc_state = XmlEscState::Csi,
                '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                    *esc_state = XmlEscState::StringEsc;
                }
                '\r' | '\n' | '\t' => {
                    if buf.as_bytes().last() != Some(&b' ')
                        && buf.len() < max_visible_bytes
                        && buf.try_reserve(1).is_ok()
                    {
                        buf.push(' ');
                    }
                }
                _ if ch.is_control()
                    || is_unicode_bidi_control(ch)
                    || is_zero_width_spoof_char(ch) => {}
                _ => {
                    let need = ch.len_utf8();
                    if buf.len() + need <= max_visible_bytes && buf.try_reserve(need).is_ok() {
                        buf.push(ch);
                    } else {
                        break;
                    }
                }
            }
        }
    }

    struct ErrorXmlVisitor {
        code: String,
        message: String,
        code_raw_bytes: usize,
        message_raw_bytes: usize,
        code_esc_state: XmlEscState,
        message_esc_state: XmlEscState,
        has_code: bool,
        has_message: bool,
    }

    impl RootScopedXmlVisitor for ErrorXmlVisitor {
        fn on_unexpected_root(&mut self, _found: &str, _is_empty: bool) -> Result<(), S3nomiError> {
            Ok(())
        }

        fn on_start(&mut self, path: &[String]) {
            if path_eq(path, &["Code"]) && !self.has_code {
                self.code.clear();
                self.code_raw_bytes = 0;
                self.code_esc_state = XmlEscState::Normal;
            } else if path_eq(path, &["Message"]) && !self.has_message {
                self.message.clear();
                self.message_raw_bytes = 0;
                self.message_esc_state = XmlEscState::Normal;
            }
        }

        fn on_empty(&mut self, path: &[String]) {
            self.on_start(path);
        }

        fn append_text(&mut self, path: &[String], text: &str) {
            if path_eq(path, &["Code"]) && !self.has_code {
                append_sanitized_streaming(
                    &mut self.code,
                    &mut self.code_raw_bytes,
                    &mut self.code_esc_state,
                    MAX_ERROR_XML_CODE_ACCUM_BYTES,
                    text,
                );
            } else if path_eq(path, &["Message"]) && !self.has_message {
                append_sanitized_streaming(
                    &mut self.message,
                    &mut self.message_raw_bytes,
                    &mut self.message_esc_state,
                    MAX_ERROR_XML_MSG_ACCUM_BYTES,
                    text,
                );
            }
        }

        fn on_end(&mut self, path: &[String]) -> Result<(), S3nomiError> {
            if path_eq(path, &["Code"])
                && !self.has_code
                && !sanitize_wire_error_text(self.code.trim(), MAX_ERROR_XML_CODE_ACCUM_BYTES)
                    .trim()
                    .is_empty()
            {
                self.has_code = true;
            } else if path_eq(path, &["Message"])
                && !self.has_message
                && !sanitize_wire_error_text(self.message.trim(), MAX_ERROR_XML_MSG_ACCUM_BYTES)
                    .trim()
                    .is_empty()
            {
                self.has_message = true;
            }
            Ok(())
        }
    }

    let mut visitor = ErrorXmlVisitor {
        code: String::new(),
        message: String::new(),
        code_raw_bytes: 0,
        message_raw_bytes: 0,
        code_esc_state: XmlEscState::Normal,
        message_esc_state: XmlEscState::Normal,
        has_code: false,
        has_message: false,
    };
    walk_root_scoped_xml(trimmed, "Error", "Error", false, &mut visitor).ok()?;
    let sanitized_code =
        sanitize_wire_error_text(visitor.code.trim(), MAX_ERROR_XML_CODE_ACCUM_BYTES);
    let clean_code =
        truncate_utf8_safe_with_suffix(sanitized_code.trim(), MAX_WIRE_ERROR_TEXT_BYTES, "...");
    if clean_code.is_empty() {
        return None;
    }
    let sanitized_msg =
        sanitize_wire_error_text(visitor.message.trim(), MAX_ERROR_XML_MSG_ACCUM_BYTES);
    let clean_message =
        truncate_utf8_safe_with_suffix(sanitized_msg.trim(), MAX_WIRE_ERROR_TEXT_BYTES, "...");
    Some(S3XmlError {
        code: clean_code,
        message: clean_message,
    })
}

/// Parses an S3 RFC 3339 timestamp (`<Initiated>`) into UTC epoch milliseconds.
/// Returns `None` on missing or malformed timestamps so unknown dates are never treated as stale.
pub fn parse_s3_iso8601_millis(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    parse_rfc3339_to_epoch_millis(trimmed)
}

pub fn parse_list_multipart_uploads_page_xml(
    xml: &str,
) -> Result<MultipartUploadPage, S3nomiError> {
    struct ListMultipartUploadsVisitor {
        uploads: Vec<MultipartUploadRecord>,
        is_truncated: bool,
        next_key_marker: Option<String>,
        next_upload_id_marker: Option<String>,
        cur_key: String,
        cur_upload_id: String,
        cur_initiated: String,
        cur_top_text: String,
    }

    impl RootScopedXmlVisitor for ListMultipartUploadsVisitor {
        fn on_unexpected_root(&mut self, _found: &str, _is_empty: bool) -> Result<(), S3nomiError> {
            Ok(())
        }

        fn on_start(&mut self, path: &[String]) {
            if path_eq(path, &["Upload"]) {
                self.cur_key.clear();
                self.cur_upload_id.clear();
                self.cur_initiated.clear();
            } else if path_eq(path, &["Upload", "Key"]) {
                self.cur_key.clear();
            } else if path_eq(path, &["Upload", "UploadId"]) {
                self.cur_upload_id.clear();
            } else if path_eq(path, &["Upload", "Initiated"]) {
                self.cur_initiated.clear();
            } else if path_eq(path, &["IsTruncated"])
                || path_eq(path, &["NextKeyMarker"])
                || path_eq(path, &["NextUploadIdMarker"])
            {
                self.cur_top_text.clear();
            }
        }

        fn on_empty(&mut self, path: &[String]) {
            if path_eq(path, &["IsTruncated"]) {
                self.is_truncated = false;
            } else if path_eq(path, &["NextKeyMarker"]) {
                self.next_key_marker = None;
            } else if path_eq(path, &["NextUploadIdMarker"]) {
                self.next_upload_id_marker = None;
            } else {
                self.on_start(path);
            }
        }

        fn target_text_buf(&mut self, path: &[String]) -> Option<&mut String> {
            if path_eq(path, &["Upload", "Key"]) {
                Some(&mut self.cur_key)
            } else if path_eq(path, &["Upload", "UploadId"]) {
                Some(&mut self.cur_upload_id)
            } else if path_eq(path, &["Upload", "Initiated"]) {
                Some(&mut self.cur_initiated)
            } else if path_eq(path, &["IsTruncated"])
                || path_eq(path, &["NextKeyMarker"])
                || path_eq(path, &["NextUploadIdMarker"])
            {
                Some(&mut self.cur_top_text)
            } else {
                None
            }
        }

        fn on_end(&mut self, path: &[String]) -> Result<(), S3nomiError> {
            if path_eq(path, &["Upload"]) {
                let clean_uid = self.cur_upload_id.trim();
                if !clean_uid.is_empty() && validate_object_key(&self.cur_key).is_ok() {
                    let key = normalize_object_key(&self.cur_key).to_string();
                    let initiated_ms = parse_s3_iso8601_millis(&self.cur_initiated);
                    self.uploads.push(MultipartUploadRecord {
                        key,
                        upload_id: clean_uid.to_string(),
                        initiated_ms,
                    });
                }
            } else if path_eq(path, &["IsTruncated"]) {
                let trimmed = self.cur_top_text.trim();
                if trimmed.eq_ignore_ascii_case("true") {
                    self.is_truncated = true;
                } else if trimmed.eq_ignore_ascii_case("false") || trimmed.is_empty() {
                    self.is_truncated = false;
                } else {
                    return Err(S3nomiError::internal(format!(
                        "Invalid ListMultipartUploads XML: invalid <IsTruncated> value '{trimmed}'"
                    )));
                }
            } else if path_eq(path, &["NextKeyMarker"]) {
                self.next_key_marker = if self.cur_top_text.is_empty() {
                    None
                } else {
                    Some(self.cur_top_text.clone())
                };
            } else if path_eq(path, &["NextUploadIdMarker"]) {
                self.next_upload_id_marker = if self.cur_top_text.is_empty() {
                    None
                } else {
                    Some(self.cur_top_text.clone())
                };
            }
            Ok(())
        }
    }

    let mut visitor = ListMultipartUploadsVisitor {
        uploads: Vec::new(),
        is_truncated: false,
        next_key_marker: None,
        next_upload_id_marker: None,
        cur_key: String::new(),
        cur_upload_id: String::new(),
        cur_initiated: String::new(),
        cur_top_text: String::new(),
    };
    walk_root_scoped_xml(
        xml,
        "ListMultipartUploads",
        "ListMultipartUploadsResult",
        true,
        &mut visitor,
    )?;

    let (next_key_marker, next_upload_id_marker) = if visitor.is_truncated {
        let km = visitor.next_key_marker.filter(|m| !m.is_empty());
        let um = visitor.next_upload_id_marker.filter(|m| !m.is_empty());
        if km.is_none() && um.is_none() {
            return Err(S3nomiError::internal(
                "Invalid ListMultipartUploads XML: <IsTruncated>true</IsTruncated> missing <NextKeyMarker> / <NextUploadIdMarker>",
            ));
        }
        (km, um)
    } else {
        (None, None)
    };

    Ok(MultipartUploadPage {
        uploads: visitor.uploads,
        is_truncated: visitor.is_truncated,
        next_key_marker,
        next_upload_id_marker,
    })
}

pub fn parse_list_objects_page_xml(xml: &str, _bucket: &str) -> Result<S3ObjectPage, S3nomiError> {
    struct ListObjectsVisitor {
        records: Vec<S3ObjectRecord>,
        is_truncated: bool,
        next_token: Option<String>,
        cur_key: String,
        cur_size: String,
        cur_etag: String,
        cur_last_modified: String,
        cur_top_text: String,
    }

    impl RootScopedXmlVisitor for ListObjectsVisitor {
        fn on_unexpected_root(&mut self, _found: &str, _is_empty: bool) -> Result<(), S3nomiError> {
            Ok(())
        }

        fn on_start(&mut self, path: &[String]) {
            if path_eq(path, &["Contents"]) {
                self.cur_key.clear();
                self.cur_size.clear();
                self.cur_etag.clear();
                self.cur_last_modified.clear();
            } else if path_eq(path, &["Contents", "Key"]) {
                self.cur_key.clear();
            } else if path_eq(path, &["Contents", "Size"]) {
                self.cur_size.clear();
            } else if path_eq(path, &["Contents", "ETag"]) {
                self.cur_etag.clear();
            } else if path_eq(path, &["Contents", "LastModified"]) {
                self.cur_last_modified.clear();
            } else if path_eq(path, &["IsTruncated"]) || path_eq(path, &["NextContinuationToken"]) {
                self.cur_top_text.clear();
            }
        }

        fn on_empty(&mut self, path: &[String]) {
            if path_eq(path, &["IsTruncated"]) {
                self.is_truncated = false;
            } else if path_eq(path, &["NextContinuationToken"]) {
                self.next_token = None;
            } else {
                self.on_start(path);
            }
        }

        fn target_text_buf(&mut self, path: &[String]) -> Option<&mut String> {
            if path_eq(path, &["Contents", "Key"]) {
                Some(&mut self.cur_key)
            } else if path_eq(path, &["Contents", "Size"]) {
                Some(&mut self.cur_size)
            } else if path_eq(path, &["Contents", "ETag"]) {
                Some(&mut self.cur_etag)
            } else if path_eq(path, &["Contents", "LastModified"]) {
                Some(&mut self.cur_last_modified)
            } else if path_eq(path, &["IsTruncated"]) || path_eq(path, &["NextContinuationToken"]) {
                Some(&mut self.cur_top_text)
            } else {
                None
            }
        }

        fn on_end(&mut self, path: &[String]) -> Result<(), S3nomiError> {
            if path_eq(path, &["Contents"]) {
                if validate_object_key(&self.cur_key).is_ok() {
                    let key = normalize_object_key(&self.cur_key).to_string();
                    let size_bytes = self.cur_size.trim().parse::<u64>().unwrap_or(0);
                    let etag = normalize_etag(&self.cur_etag);
                    let last_modified =
                        parse_rfc3339_to_epoch_millis(self.cur_last_modified.trim())
                            .unwrap_or_else(|| UtcDateTime::UNIX_EPOCH.timestamp_millis());
                    self.records.push(S3ObjectRecord {
                        key,
                        size_bytes,
                        last_modified,
                        etag,
                        data_map: SPOOLED_DATAMAP.to_string(),
                        batch_offset: 0,
                        file_length: size_bytes,
                    });
                }
            } else if path_eq(path, &["IsTruncated"]) {
                let trimmed = self.cur_top_text.trim();
                if trimmed.eq_ignore_ascii_case("true") {
                    self.is_truncated = true;
                } else if trimmed.eq_ignore_ascii_case("false") || trimmed.is_empty() {
                    self.is_truncated = false;
                } else {
                    return Err(S3nomiError::internal(format!(
                        "Invalid ListObjectsV2 XML: invalid <IsTruncated> value '{trimmed}'"
                    )));
                }
            } else if path_eq(path, &["NextContinuationToken"]) {
                self.next_token = if self.cur_top_text.is_empty() {
                    None
                } else {
                    Some(self.cur_top_text.clone())
                };
            }
            Ok(())
        }
    }

    let mut visitor = ListObjectsVisitor {
        records: Vec::new(),
        is_truncated: false,
        next_token: None,
        cur_key: String::new(),
        cur_size: String::new(),
        cur_etag: String::new(),
        cur_last_modified: String::new(),
        cur_top_text: String::new(),
    };
    walk_root_scoped_xml(xml, "ListObjectsV2", "ListBucketResult", true, &mut visitor)?;

    let next_continuation_token = if visitor.is_truncated {
        let token = visitor.next_token.filter(|t| !t.is_empty()).ok_or_else(|| {
            S3nomiError::internal(
                "Invalid ListObjectsV2 XML: <IsTruncated>true</IsTruncated> missing <NextContinuationToken>",
            )
        })?;
        Some(token)
    } else {
        None
    };

    Ok(S3ObjectPage {
        objects: visitor.records,
        next_continuation_token,
    })
}

pub fn parse_list_objects_xml(xml: &str, bucket: &str) -> Result<Vec<S3ObjectRecord>, S3nomiError> {
    Ok(parse_list_objects_page_xml(xml, bucket)?.objects)
}

/// Returns the `NextContinuationToken` if the listing is truncated, else `None`.
pub fn parse_next_continuation_token(xml: &str) -> Option<String> {
    parse_list_objects_page_xml(xml, "")
        .ok()
        .and_then(|page| page.next_continuation_token)
}

pub fn parse_list_buckets_xml(xml: &str) -> Result<Vec<String>, S3nomiError> {
    Ok(parse_list_buckets_xml_with_owner(xml)?.0)
}

/// Parses `<ListAllMyBucketsResult>` returning `(bucket_names, owner_id)` (`29.6`, `29.38`).
/// On `s3nomi`, `<Owner><ID>` carries the authenticated `tenant_id` in the XML body even when
/// a reverse proxy omits `x-s3nomi-tenant-id` from `Access-Control-Expose-Headers`.
pub fn parse_list_buckets_xml_with_owner(
    xml: &str,
) -> Result<(Vec<String>, Option<String>), S3nomiError> {
    struct ListBucketsVisitor {
        buckets: Vec<String>,
        owner_id: Option<String>,
        cur_name: String,
        cur_owner_id: String,
    }

    impl RootScopedXmlVisitor for ListBucketsVisitor {
        fn on_unexpected_root(&mut self, _found: &str, _is_empty: bool) -> Result<(), S3nomiError> {
            Ok(())
        }

        fn on_start(&mut self, path: &[String]) {
            if path_eq(path, &["Buckets", "Bucket"])
                || path_eq(path, &["Buckets", "Bucket", "Name"])
            {
                self.cur_name.clear();
            } else if path_eq(path, &["Owner", "ID"]) {
                self.cur_owner_id.clear();
            }
        }

        fn on_empty(&mut self, path: &[String]) {
            self.on_start(path);
        }

        fn target_text_buf(&mut self, path: &[String]) -> Option<&mut String> {
            if path_eq(path, &["Buckets", "Bucket", "Name"]) {
                Some(&mut self.cur_name)
            } else if path_eq(path, &["Owner", "ID"]) {
                Some(&mut self.cur_owner_id)
            } else {
                None
            }
        }

        fn on_end(&mut self, path: &[String]) -> Result<(), S3nomiError> {
            if path_eq(path, &["Buckets", "Bucket"]) {
                let trimmed = self.cur_name.trim();
                if !trimmed.is_empty() {
                    self.buckets.push(trimmed.to_string());
                }
            } else if path_eq(path, &["Owner", "ID"]) {
                let trimmed = self.cur_owner_id.trim();
                if !trimmed.is_empty() && self.owner_id.is_none() {
                    self.owner_id = Some(trimmed.to_string());
                }
            }
            Ok(())
        }
    }

    let mut visitor = ListBucketsVisitor {
        buckets: Vec::new(),
        owner_id: None,
        cur_name: String::new(),
        cur_owner_id: String::new(),
    };
    walk_root_scoped_xml(
        xml,
        "ListBuckets",
        "ListAllMyBucketsResult",
        true,
        &mut visitor,
    )?;
    Ok((visitor.buckets, visitor.owner_id))
}

fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Builds the `<CompleteMultipartUpload>` XML request body sorting parts strictly by `part_number`.
pub fn format_complete_multipart_upload_xml(parts: &[(i32, String)]) -> String {
    let mut sorted = parts.to_vec();
    sorted.sort_by_key(|(pn, _)| *pn);
    let mut xml = String::with_capacity(64 + sorted.len() * 96);
    xml.push_str("<CompleteMultipartUpload>");
    for (part_number, etag) in sorted {
        let quoted_etag = if etag.starts_with('"') && etag.ends_with('"') {
            etag
        } else {
            format!("\"{}\"", etag.trim_matches('"'))
        };
        xml.push_str("<Part><PartNumber>");
        xml.push_str(&part_number.to_string());
        xml.push_str("</PartNumber><ETag>");
        xml.push_str(&escape_xml_text(&quoted_etag));
        xml.push_str("</ETag></Part>");
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml
}

/// Parses `<InitiateMultipartUploadResult>` XML returning the non-empty `<UploadId>`.
pub fn parse_initiate_multipart_upload_xml(xml: &str) -> Result<String, S3nomiError> {
    struct InitiateMpuVisitor {
        upload_id: String,
    }

    impl RootScopedXmlVisitor for InitiateMpuVisitor {
        fn on_unexpected_root(&mut self, _found: &str, _is_empty: bool) -> Result<(), S3nomiError> {
            Ok(())
        }

        fn on_start(&mut self, path: &[String]) {
            if path_eq(path, &["UploadId"]) {
                self.upload_id.clear();
            }
        }

        fn on_empty(&mut self, path: &[String]) {
            self.on_start(path);
        }

        fn target_text_buf(&mut self, path: &[String]) -> Option<&mut String> {
            if path_eq(path, &["UploadId"]) {
                Some(&mut self.upload_id)
            } else {
                None
            }
        }
    }

    let mut visitor = InitiateMpuVisitor {
        upload_id: String::new(),
    };
    walk_root_scoped_xml(
        xml,
        "InitiateMultipartUpload",
        "InitiateMultipartUploadResult",
        false,
        &mut visitor,
    )?;
    let clean = visitor.upload_id.trim();
    if clean.is_empty() {
        return Err(S3nomiError::internal(
            "Invalid InitiateMultipartUpload XML: missing <UploadId>",
        ));
    }
    Ok(clean.to_string())
}

/// Parses `<CompleteMultipartUploadResult>` XML returning the normalized `<ETag>`
/// (and rejecting S3 `<Error>` bodies returned on HTTP 200).
pub fn parse_complete_multipart_upload_xml(xml: &str) -> Result<String, S3nomiError> {
    let clean_xml = xml.trim_start_matches('\u{feff}');

    struct CompleteMpuVisitor<'a> {
        raw_xml: &'a str,
        etag: String,
    }

    impl RootScopedXmlVisitor for CompleteMpuVisitor<'_> {
        fn on_unexpected_root(&mut self, found: &str, _is_empty: bool) -> Result<(), S3nomiError> {
            if found == "Error" {
                let parsed = parse_s3_error_xml(self.raw_xml);
                let code = parsed
                    .as_ref()
                    .map(|err| classify_s3_xml_error_code(200, &err.code))
                    .unwrap_or(S3nomiErrorCode::Internal);
                let detail = match parsed {
                    Some(err) if !err.message.is_empty() => {
                        format!("{}: {}", err.code, err.message)
                    }
                    Some(err) => err.code,
                    None => {
                        sanitize_wire_error_text(self.raw_xml.trim(), MAX_WIRE_ERROR_TEXT_BYTES)
                    }
                };
                return Err(S3nomiError::new(
                    code,
                    format!("S3 CompleteMultipartUpload returned in-body error: {detail}"),
                ));
            }
            Ok(())
        }

        fn on_start(&mut self, path: &[String]) {
            if path_eq(path, &["ETag"]) {
                self.etag.clear();
            }
        }

        fn on_empty(&mut self, path: &[String]) {
            self.on_start(path);
        }

        fn target_text_buf(&mut self, path: &[String]) -> Option<&mut String> {
            if path_eq(path, &["ETag"]) {
                Some(&mut self.etag)
            } else {
                None
            }
        }
    }

    let mut visitor = CompleteMpuVisitor {
        raw_xml: clean_xml,
        etag: String::new(),
    };
    walk_root_scoped_xml(
        clean_xml,
        "CompleteMultipartUpload",
        "CompleteMultipartUploadResult",
        true,
        &mut visitor,
    )?;
    Ok(normalize_etag(&visitor.etag))
}

/// Parses `<VersioningConfiguration><Status>Enabled|Suspended</Status></VersioningConfiguration>`
/// returned by `GET /{bucket}?versioning` (`38.2`), returning `Ok(None)` when `<Status>` is absent
/// or empty (unversioned bucket) or when the 200 response body is empty.
pub fn parse_bucket_versioning_status_xml(xml: &str) -> Result<Option<String>, S3nomiError> {
    let trimmed = xml.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    struct VersioningConfigVisitor {
        status: String,
    }

    impl RootScopedXmlVisitor for VersioningConfigVisitor {
        fn on_unexpected_root(&mut self, _found: &str, _is_empty: bool) -> Result<(), S3nomiError> {
            Ok(())
        }

        fn on_start(&mut self, path: &[String]) {
            if path_eq(path, &["Status"]) {
                self.status.clear();
            }
        }

        fn on_empty(&mut self, path: &[String]) {
            self.on_start(path);
        }

        fn target_text_buf(&mut self, path: &[String]) -> Option<&mut String> {
            if path_eq(path, &["Status"]) {
                Some(&mut self.status)
            } else {
                None
            }
        }
    }

    let mut visitor = VersioningConfigVisitor {
        status: String::new(),
    };
    walk_root_scoped_xml(
        trimmed,
        "GetBucketVersioning",
        "VersioningConfiguration",
        true,
        &mut visitor,
    )?;
    let clean = visitor.status.trim();
    if clean.is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean.to_string()))
    }
}

/// Formats the XML body required by `PUT /{bucket}?versioning` (`../s3nomi` requires an explicit
/// `<Status>` of `Enabled` or `Suspended`) (`38.2`).
pub fn format_put_bucket_versioning_xml(
    mode: crate::api::client::config::BucketVersioningMode,
) -> &'static str {
    match mode {
        crate::api::client::config::BucketVersioningMode::Unversioned => {
            "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Suspended</Status></VersioningConfiguration>"
        }
        crate::api::client::config::BucketVersioningMode::EconomicCoalesced
        | crate::api::client::config::BucketVersioningMode::StrictS3 => {
            "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Enabled</Status></VersioningConfiguration>"
        }
    }
}
