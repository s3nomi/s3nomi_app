use super::*;
use crate::errors::{S3nomiError, S3nomiErrorCode};

/// Structured S3 `<Error><Code>...</Code><Message>...</Message></Error>` payload (`30.6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3XmlError {
    pub code: String,
    pub message: String,
}

/// Maps a standard AWS S3 / S3nomi XML `<Error><Code>` token (plus HTTP status fallback)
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
        "InvalidBucketName" => S3nomiErrorCode::InvalidBucketName,
        "KeyTooLongError" | "InvalidKey" => S3nomiErrorCode::InvalidObjectKey,
        "EntityTooLarge" | "MaxMessageLengthExceeded" => S3nomiErrorCode::ObjectTooLargeForBuffer,
        "BucketAlreadyExists" | "BucketAlreadyOwnedByYou" => S3nomiErrorCode::AlreadyExists,
        _ => match status {
            401 | 403 => S3nomiErrorCode::AuthFailed,
            404 => S3nomiErrorCode::NotFound,
            408 => S3nomiErrorCode::StreamInterrupted,
            429 | 503 => S3nomiErrorCode::RateLimited,
            _ => S3nomiErrorCode::Internal,
        },
    }
}

/// Parses an S3 XML `<Error>` response body strictly at root depth (`<Error>` -> direct children
/// `<Code>` and `<Message>`), returning `None` if `xml` is not a well-formed `<Error>` document
/// with a non-empty `<Code>`.
pub fn parse_s3_error_xml(xml: &str) -> Option<S3XmlError> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let trimmed = xml.trim_start_matches('\u{feff}').trim();
    if !trimmed.starts_with('<') {
        return None;
    }

    let mut reader = Reader::from_str(trimmed);
    reader.config_mut().trim_text(false);

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ErrField {
        None,
        Code,
        Message,
    }

    let mut root_seen = false;
    let mut root_closed = false;
    let mut root_depth = 0usize;
    let mut active_field = ErrField::None;
    let mut code = String::new();
    let mut message = String::new();
    let mut has_code = false;
    let mut has_message = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    if root_closed || name != "Error" {
                        return None;
                    }
                    root_seen = true;
                    root_depth = 1;
                    active_field = ErrField::None;
                } else if root_depth == 1 {
                    root_depth = 2;
                    if name == "Code" && !has_code {
                        code.clear();
                        active_field = ErrField::Code;
                    } else if name == "Message" && !has_message {
                        message.clear();
                        active_field = ErrField::Message;
                    } else {
                        active_field = ErrField::None;
                    }
                } else {
                    root_depth += 1;
                    active_field = ErrField::None;
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    return None;
                } else if root_depth == 1 {
                    if name == "Code" && !has_code {
                        code.clear();
                    } else if name == "Message" && !has_message {
                        message.clear();
                    }
                }
            }
            Ok(Event::Text(t)) => {
                if root_depth == 0 {
                    if !t.xml10_content().trim().is_empty() {
                        return None;
                    }
                } else if root_depth == 2 {
                    match active_field {
                        ErrField::Code => code.push_str(&t.xml10_content()),
                        ErrField::Message => message.push_str(&t.xml10_content()),
                        ErrField::None => {}
                    }
                }
            }
            Ok(Event::CData(c)) => {
                if root_depth == 0 {
                    return None;
                } else if root_depth == 2 {
                    match active_field {
                        ErrField::Code => code.push_str(&c),
                        ErrField::Message => message.push_str(&c),
                        ErrField::None => {}
                    }
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if root_depth == 0 {
                    return None;
                } else if root_depth == 2 {
                    match active_field {
                        ErrField::Code => append_xml_general_ref(&mut code, &r),
                        ErrField::Message => append_xml_general_ref(&mut message, &r),
                        ErrField::None => {}
                    }
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 1 {
                    root_depth = 0;
                    root_closed = true;
                    active_field = ErrField::None;
                } else if root_depth == 2 {
                    if active_field == ErrField::Code && name == "Code" && !code.trim().is_empty() {
                        has_code = true;
                    } else if active_field == ErrField::Message
                        && name == "Message"
                        && !message.trim().is_empty()
                    {
                        has_message = true;
                    }
                    root_depth = 1;
                    active_field = ErrField::None;
                } else {
                    root_depth = root_depth.saturating_sub(1);
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }

    if !root_seen || !root_closed || root_depth != 0 {
        return None;
    }
    let clean_code = code.trim();
    if clean_code.is_empty() {
        return None;
    }
    Some(S3XmlError {
        code: clean_code.to_string(),
        message: message.trim().to_string(),
    })
}

fn append_xml_general_ref(buf: &mut String, r: &quick_xml::events::BytesRef<'_>) {
    if let Ok(Some(ch)) = r.resolve_char_ref() {
        buf.push(ch);
    } else if let Some(entity) = quick_xml::escape::resolve_xml_entity(r.as_ref()) {
        buf.push_str(entity);
    } else {
        buf.push('&');
        buf.push_str(r.as_ref());
        buf.push(';');
    }
}

pub fn parse_list_objects_page_xml(xml: &str, _bucket: &str) -> Result<S3ObjectPage, S3nomiError> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut records = Vec::new();
    let mut is_truncated = false;
    let mut next_token: Option<String> = None;

    let mut root_seen = false;
    let mut root_closed = false;
    // Depth relative to `<ListBucketResult>`:
    // 0 = outside `<ListBucketResult>`
    // 1 = directly inside `<ListBucketResult>`
    // 2 = inside a direct child of `<ListBucketResult>` (`Contents`, `IsTruncated`, `NextContinuationToken`, `CommonPrefixes`, etc.)
    // >=3 = deeper descendants
    let mut root_depth: usize = 0;

    // Depth inside `<Contents>`:
    // 0 = outside `<Contents>`
    // 1 = directly inside `<Contents>`
    // 2 = inside a direct child of `<Contents>` (`Key`, `Size`, `ETag`, `LastModified`, etc.)
    // >2 = inside nested descendants (e.g. `<Owner><ID>`)
    let mut contents_depth: usize = 0;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ActiveField {
        None,
        ContentsKey,
        ContentsSize,
        ContentsETag,
        ContentsLastModified,
        TopIsTruncated,
        TopNextContinuationToken,
    }

    let mut active_field = ActiveField::None;
    let mut cur_key = String::new();
    let mut cur_size = String::new();
    let mut cur_etag = String::new();
    let mut cur_last_modified = String::new();
    let mut cur_top_text = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    if root_closed {
                        return Err(S3nomiError::internal(
                            "Invalid ListObjectsV2 XML: unexpected element after closing </ListBucketResult>",
                        ));
                    }
                    if name != "ListBucketResult" {
                        return Err(S3nomiError::internal(format!(
                            "Invalid ListObjectsV2 XML: expected <ListBucketResult> root element, found <{}>",
                            name
                        )));
                    }
                    root_seen = true;
                    root_depth = 1;
                    active_field = ActiveField::None;
                } else if root_depth == 1 {
                    root_depth = 2;
                    if name == "Contents" {
                        contents_depth = 1;
                        active_field = ActiveField::None;
                        cur_key.clear();
                        cur_size.clear();
                        cur_etag.clear();
                        cur_last_modified.clear();
                    } else if name == "IsTruncated" {
                        active_field = ActiveField::TopIsTruncated;
                        cur_top_text.clear();
                    } else if name == "NextContinuationToken" {
                        active_field = ActiveField::TopNextContinuationToken;
                        cur_top_text.clear();
                    } else {
                        active_field = ActiveField::None;
                    }
                } else {
                    root_depth += 1;
                    if contents_depth > 0 {
                        contents_depth += 1;
                        if contents_depth == 2 {
                            active_field = match name {
                                "Key" => {
                                    cur_key.clear();
                                    ActiveField::ContentsKey
                                }
                                "Size" => {
                                    cur_size.clear();
                                    ActiveField::ContentsSize
                                }
                                "ETag" => {
                                    cur_etag.clear();
                                    ActiveField::ContentsETag
                                }
                                "LastModified" => {
                                    cur_last_modified.clear();
                                    ActiveField::ContentsLastModified
                                }
                                _ => ActiveField::None,
                            };
                        } else {
                            active_field = ActiveField::None;
                        }
                    } else {
                        active_field = ActiveField::None;
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    if root_closed {
                        return Err(S3nomiError::internal(
                            "Invalid ListObjectsV2 XML: unexpected element after closing </ListBucketResult>",
                        ));
                    }
                    if name != "ListBucketResult" {
                        return Err(S3nomiError::internal(format!(
                            "Invalid ListObjectsV2 XML: expected <ListBucketResult> root element, found <{}/>",
                            name
                        )));
                    }
                    root_seen = true;
                    root_closed = true;
                } else if contents_depth == 1 {
                    match name {
                        "Key" => cur_key.clear(),
                        "Size" => cur_size.clear(),
                        "ETag" => cur_etag.clear(),
                        "LastModified" => cur_last_modified.clear(),
                        _ => {}
                    }
                } else if root_depth == 1 {
                    if name == "IsTruncated" {
                        is_truncated = false;
                    } else if name == "NextContinuationToken" {
                        next_token = None;
                    }
                }
            }
            Ok(Event::Text(t)) => {
                if root_depth == 0 {
                    if !t.xml10_content().trim().is_empty() {
                        return Err(S3nomiError::internal(
                            "Invalid ListObjectsV2 XML: unexpected text outside <ListBucketResult>",
                        ));
                    }
                    continue;
                }
                let target = match active_field {
                    ActiveField::ContentsKey if contents_depth == 2 => Some(&mut cur_key),
                    ActiveField::ContentsSize if contents_depth == 2 => Some(&mut cur_size),
                    ActiveField::ContentsETag if contents_depth == 2 => Some(&mut cur_etag),
                    ActiveField::ContentsLastModified if contents_depth == 2 => {
                        Some(&mut cur_last_modified)
                    }
                    ActiveField::TopIsTruncated | ActiveField::TopNextContinuationToken
                        if root_depth == 2 && contents_depth == 0 =>
                    {
                        Some(&mut cur_top_text)
                    }
                    _ => None,
                };
                if let Some(buf) = target {
                    buf.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(c)) => {
                if root_depth == 0 {
                    return Err(S3nomiError::internal(
                        "Invalid ListObjectsV2 XML: unexpected CDATA outside <ListBucketResult>",
                    ));
                }
                let target = match active_field {
                    ActiveField::ContentsKey if contents_depth == 2 => Some(&mut cur_key),
                    ActiveField::ContentsSize if contents_depth == 2 => Some(&mut cur_size),
                    ActiveField::ContentsETag if contents_depth == 2 => Some(&mut cur_etag),
                    ActiveField::ContentsLastModified if contents_depth == 2 => {
                        Some(&mut cur_last_modified)
                    }
                    ActiveField::TopIsTruncated | ActiveField::TopNextContinuationToken
                        if root_depth == 2 && contents_depth == 0 =>
                    {
                        Some(&mut cur_top_text)
                    }
                    _ => None,
                };
                if let Some(buf) = target {
                    buf.push_str(&c);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if root_depth == 0 {
                    return Err(S3nomiError::internal(
                        "Invalid ListObjectsV2 XML: unexpected entity reference outside <ListBucketResult>",
                    ));
                }
                let target = match active_field {
                    ActiveField::ContentsKey if contents_depth == 2 => Some(&mut cur_key),
                    ActiveField::ContentsSize if contents_depth == 2 => Some(&mut cur_size),
                    ActiveField::ContentsETag if contents_depth == 2 => Some(&mut cur_etag),
                    ActiveField::ContentsLastModified if contents_depth == 2 => {
                        Some(&mut cur_last_modified)
                    }
                    ActiveField::TopIsTruncated | ActiveField::TopNextContinuationToken
                        if root_depth == 2 && contents_depth == 0 =>
                    {
                        Some(&mut cur_top_text)
                    }
                    _ => None,
                };
                if let Some(buf) = target {
                    append_xml_general_ref(buf, &r);
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 1 {
                    root_depth = 0;
                    root_closed = true;
                    active_field = ActiveField::None;
                } else if contents_depth > 0 {
                    root_depth = root_depth.saturating_sub(1);
                    if contents_depth == 2 {
                        active_field = ActiveField::None;
                        contents_depth = 1;
                    } else if contents_depth == 1 && name == "Contents" {
                        contents_depth = 0;
                        active_field = ActiveField::None;
                        if validate_object_key(&cur_key).is_ok() {
                            let key = normalize_object_key(&cur_key).to_string();
                            let size_bytes = cur_size.trim().parse::<u64>().unwrap_or(0);
                            let etag = normalize_etag(&cur_etag);
                            let last_modified =
                                DateTime::parse_from_rfc3339(cur_last_modified.trim())
                                    .ok()
                                    .map(|dt| dt.with_timezone(&Utc).timestamp_millis())
                                    .unwrap_or_else(|| {
                                        DateTime::<Utc>::UNIX_EPOCH.timestamp_millis()
                                    });
                            records.push(S3ObjectRecord {
                                key,
                                size_bytes,
                                last_modified,
                                etag,
                                data_map: SPOOLED_DATAMAP.to_string(),
                                batch_offset: 0,
                                file_length: size_bytes,
                            });
                        }
                    } else {
                        contents_depth = contents_depth.saturating_sub(1);
                    }
                } else {
                    root_depth = root_depth.saturating_sub(1);
                    if root_depth == 1 {
                        if active_field == ActiveField::TopIsTruncated && name == "IsTruncated" {
                            let trimmed = cur_top_text.trim();
                            if trimmed.eq_ignore_ascii_case("true") {
                                is_truncated = true;
                            } else if trimmed.eq_ignore_ascii_case("false") || trimmed.is_empty() {
                                is_truncated = false;
                            } else {
                                return Err(S3nomiError::internal(format!(
                                    "Invalid ListObjectsV2 XML: invalid <IsTruncated> value '{}'",
                                    trimmed
                                )));
                            }
                        } else if active_field == ActiveField::TopNextContinuationToken
                            && name == "NextContinuationToken"
                        {
                            if cur_top_text.is_empty() {
                                next_token = None;
                            } else {
                                next_token = Some(cur_top_text.clone());
                            }
                        }
                        active_field = ActiveField::None;
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(S3nomiError::internal(format!(
                    "Invalid ListObjectsV2 XML: {}",
                    e
                )));
            }
            _ => {}
        }
    }

    if !root_seen || !root_closed || root_depth != 0 {
        return Err(S3nomiError::internal(
            "Invalid ListObjectsV2 XML: missing or unclosed <ListBucketResult> root element",
        ));
    }

    let next_continuation_token = if is_truncated {
        let token = next_token.filter(|t| !t.is_empty()).ok_or_else(|| {
            S3nomiError::internal(
                "Invalid ListObjectsV2 XML: <IsTruncated>true</IsTruncated> missing <NextContinuationToken>",
            )
        })?;
        Some(token)
    } else {
        None
    };

    Ok(S3ObjectPage {
        objects: records,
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
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut buckets = Vec::new();
    let mut owner_id: Option<String> = None;
    let mut root_seen = false;
    let mut root_closed = false;
    // Depth relative to `<ListAllMyBucketsResult>`:
    // 0 = outside `<ListAllMyBucketsResult>`
    // 1 = directly inside `<ListAllMyBucketsResult>`
    // 2 = inside a direct child of `<ListAllMyBucketsResult>` (`<Buckets>`, `<Owner>`, etc.)
    // 3 = inside a direct child of `<Buckets>` (`<Bucket>`) or `<Owner>` (`<ID>`, `<DisplayName>`)
    // 4 = inside a direct child of `<Bucket>` (`<Name>`, `<CreationDate>`, etc.)
    // >4 = deeper descendants
    let mut root_depth: usize = 0;
    let mut in_buckets_container = false;
    let mut in_owner_container = false;
    let mut in_bucket_entry = false;
    let mut in_name = false;
    let mut in_owner_id = false;
    let mut cur_name = String::new();
    let mut cur_owner_id = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    if root_closed {
                        return Err(S3nomiError::internal(
                            "Invalid ListBuckets XML: unexpected element after closing </ListAllMyBucketsResult>",
                        ));
                    }
                    if name != "ListAllMyBucketsResult" {
                        return Err(S3nomiError::internal(format!(
                            "Invalid ListBuckets XML: expected <ListAllMyBucketsResult> root element, found <{}>",
                            name
                        )));
                    }
                    root_seen = true;
                    root_depth = 1;
                } else if root_depth == 1 {
                    root_depth = 2;
                    in_buckets_container = name == "Buckets";
                    in_owner_container = name == "Owner";
                } else if root_depth == 2 {
                    root_depth = 3;
                    if in_buckets_container && name == "Bucket" {
                        in_bucket_entry = true;
                        in_name = false;
                        in_owner_id = false;
                        cur_name.clear();
                    } else if in_owner_container && name == "ID" {
                        in_bucket_entry = false;
                        in_name = false;
                        in_owner_id = true;
                        cur_owner_id.clear();
                    } else {
                        in_bucket_entry = false;
                        in_owner_id = false;
                    }
                } else if root_depth == 3 {
                    root_depth = 4;
                    in_owner_id = false;
                    if in_bucket_entry && name == "Name" {
                        in_name = true;
                        cur_name.clear();
                    } else {
                        in_name = false;
                    }
                } else {
                    root_depth += 1;
                    in_name = false;
                    in_owner_id = false;
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    if root_closed {
                        return Err(S3nomiError::internal(
                            "Invalid ListBuckets XML: unexpected element after closing </ListAllMyBucketsResult>",
                        ));
                    }
                    if name != "ListAllMyBucketsResult" {
                        return Err(S3nomiError::internal(format!(
                            "Invalid ListBuckets XML: expected <ListAllMyBucketsResult> root element, found <{}/>",
                            name
                        )));
                    }
                    root_seen = true;
                    root_closed = true;
                } else if root_depth == 3 && in_bucket_entry && name == "Name" {
                    cur_name.clear();
                } else if root_depth == 2 && in_owner_container && name == "ID" {
                    cur_owner_id.clear();
                }
            }
            Ok(Event::Text(t)) => {
                if root_depth == 0 {
                    if !t.xml10_content().trim().is_empty() {
                        return Err(S3nomiError::internal(
                            "Invalid ListBuckets XML: unexpected text outside <ListAllMyBucketsResult>",
                        ));
                    }
                } else if in_name && root_depth == 4 {
                    cur_name.push_str(&t.xml10_content());
                } else if in_owner_id && root_depth == 3 {
                    cur_owner_id.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(c)) => {
                if root_depth == 0 {
                    return Err(S3nomiError::internal(
                        "Invalid ListBuckets XML: unexpected CDATA outside <ListAllMyBucketsResult>",
                    ));
                } else if in_name && root_depth == 4 {
                    cur_name.push_str(&c);
                } else if in_owner_id && root_depth == 3 {
                    cur_owner_id.push_str(&c);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if root_depth == 0 {
                    return Err(S3nomiError::internal(
                        "Invalid ListBuckets XML: unexpected entity reference outside <ListAllMyBucketsResult>",
                    ));
                } else if in_name && root_depth == 4 {
                    append_xml_general_ref(&mut cur_name, &r);
                } else if in_owner_id && root_depth == 3 {
                    append_xml_general_ref(&mut cur_owner_id, &r);
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 1 {
                    root_depth = 0;
                    root_closed = true;
                } else if root_depth == 2 {
                    root_depth = 1;
                    in_buckets_container = false;
                    in_owner_container = false;
                } else if root_depth == 3 {
                    root_depth = 2;
                    if in_bucket_entry && name == "Bucket" {
                        in_bucket_entry = false;
                        in_name = false;
                        let trimmed = cur_name.trim();
                        if !trimmed.is_empty() {
                            buckets.push(trimmed.to_string());
                        }
                    } else if in_owner_id && name == "ID" {
                        in_owner_id = false;
                        let trimmed = cur_owner_id.trim();
                        if !trimmed.is_empty() && owner_id.is_none() {
                            owner_id = Some(trimmed.to_string());
                        }
                    }
                } else if root_depth == 4 {
                    root_depth = 3;
                    in_name = false;
                } else {
                    root_depth = root_depth.saturating_sub(1);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(S3nomiError::internal(format!(
                    "Invalid ListBuckets XML: {}",
                    e
                )));
            }
            _ => {}
        }
    }

    if !root_seen || !root_closed || root_depth != 0 {
        return Err(S3nomiError::internal(
            "Invalid ListBuckets XML: missing or unclosed <ListAllMyBucketsResult> root element",
        ));
    }

    Ok((buckets, owner_id))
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
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut root_seen = false;
    let mut root_closed = false;
    let mut root_depth = 0usize;
    let mut in_upload_id = false;
    let mut upload_id = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    if root_closed {
                        return Err(S3nomiError::internal(
                            "Invalid InitiateMultipartUpload XML: unexpected element after closing root",
                        ));
                    }
                    if name != "InitiateMultipartUploadResult" {
                        return Err(S3nomiError::internal(format!(
                            "Invalid InitiateMultipartUpload XML: expected <InitiateMultipartUploadResult>, found <{name}>"
                        )));
                    }
                    root_seen = true;
                    root_depth = 1;
                } else if root_depth == 1 {
                    root_depth = 2;
                    if name == "UploadId" {
                        in_upload_id = true;
                        upload_id.clear();
                    } else {
                        in_upload_id = false;
                    }
                } else {
                    root_depth += 1;
                    in_upload_id = false;
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    return Err(S3nomiError::internal(format!(
                        "Invalid InitiateMultipartUpload XML: empty root <{name}/> missing <UploadId>"
                    )));
                } else if root_depth == 1 && name == "UploadId" {
                    upload_id.clear();
                }
            }
            Ok(Event::Text(t)) => {
                if root_depth == 0 {
                    if !t.xml10_content().trim().is_empty() {
                        return Err(S3nomiError::internal(
                            "Invalid InitiateMultipartUpload XML: unexpected text outside root",
                        ));
                    }
                } else if in_upload_id && root_depth == 2 {
                    upload_id.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(c)) => {
                if root_depth == 0 {
                    return Err(S3nomiError::internal(
                        "Invalid InitiateMultipartUpload XML: unexpected CDATA outside root",
                    ));
                } else if in_upload_id && root_depth == 2 {
                    upload_id.push_str(&c);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if root_depth == 0 {
                    return Err(S3nomiError::internal(
                        "Invalid InitiateMultipartUpload XML: unexpected entity outside root",
                    ));
                } else if in_upload_id && root_depth == 2 {
                    append_xml_general_ref(&mut upload_id, &r);
                }
            }
            Ok(Event::End(_)) => {
                if root_depth == 1 {
                    root_depth = 0;
                    root_closed = true;
                    in_upload_id = false;
                } else if root_depth == 2 {
                    root_depth = 1;
                    in_upload_id = false;
                } else {
                    root_depth = root_depth.saturating_sub(1);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(S3nomiError::internal(format!(
                    "Invalid InitiateMultipartUpload XML: {e}"
                )))
            }
            _ => {}
        }
    }

    if !root_seen || !root_closed || root_depth != 0 {
        return Err(S3nomiError::internal(
            "Invalid InitiateMultipartUpload XML: missing or unclosed <InitiateMultipartUploadResult>",
        ));
    }
    let clean = upload_id.trim();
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
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let clean_xml = xml.trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(clean_xml);
    reader.config_mut().trim_text(false);

    let mut root_seen = false;
    let mut root_closed = false;
    let mut root_depth = 0usize;
    let mut in_etag = false;
    let mut etag = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    if root_closed {
                        return Err(S3nomiError::internal(
                            "Invalid CompleteMultipartUpload XML: unexpected element after closing root",
                        ));
                    }
                    if name == "Error" {
                        let code = parse_s3_error_xml(clean_xml)
                            .map(|err| classify_s3_xml_error_code(200, &err.code))
                            .unwrap_or(S3nomiErrorCode::Internal);
                        return Err(S3nomiError::new(
                            code,
                            format!(
                                "S3 CompleteMultipartUpload returned in-body error: {}",
                                clean_xml.trim()
                            ),
                        ));
                    }
                    if name != "CompleteMultipartUploadResult" {
                        return Err(S3nomiError::internal(format!(
                            "Invalid CompleteMultipartUpload XML: expected <CompleteMultipartUploadResult>, found <{name}>"
                        )));
                    }
                    root_seen = true;
                    root_depth = 1;
                } else if root_depth == 1 {
                    root_depth = 2;
                    if name == "ETag" {
                        in_etag = true;
                        etag.clear();
                    } else {
                        in_etag = false;
                    }
                } else {
                    root_depth += 1;
                    in_etag = false;
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if root_depth == 0 {
                    if name != "CompleteMultipartUploadResult" {
                        return Err(S3nomiError::internal(format!(
                            "Invalid CompleteMultipartUpload XML: expected <CompleteMultipartUploadResult>, found <{name}/>"
                        )));
                    }
                    root_seen = true;
                    root_closed = true;
                }
            }
            Ok(Event::Text(t)) => {
                if root_depth == 0 {
                    if !t.xml10_content().trim().is_empty() {
                        return Err(S3nomiError::internal(
                            "Invalid CompleteMultipartUpload XML: unexpected text outside root",
                        ));
                    }
                } else if in_etag && root_depth == 2 {
                    etag.push_str(&t.xml10_content());
                }
            }
            Ok(Event::CData(c)) => {
                if root_depth == 0 {
                    return Err(S3nomiError::internal(
                        "Invalid CompleteMultipartUpload XML: unexpected CDATA outside root",
                    ));
                } else if in_etag && root_depth == 2 {
                    etag.push_str(&c);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if root_depth == 0 {
                    return Err(S3nomiError::internal(
                        "Invalid CompleteMultipartUpload XML: unexpected entity outside root",
                    ));
                } else if in_etag && root_depth == 2 {
                    append_xml_general_ref(&mut etag, &r);
                }
            }
            Ok(Event::End(_)) => {
                if root_depth == 1 {
                    root_depth = 0;
                    root_closed = true;
                    in_etag = false;
                } else if root_depth == 2 {
                    root_depth = 1;
                    in_etag = false;
                } else {
                    root_depth = root_depth.saturating_sub(1);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(S3nomiError::internal(format!(
                    "Invalid CompleteMultipartUpload XML: {e}"
                )))
            }
            _ => {}
        }
    }

    if !root_seen || !root_closed || root_depth != 0 {
        return Err(S3nomiError::internal(
            "Invalid CompleteMultipartUpload XML: missing or unclosed <CompleteMultipartUploadResult>",
        ));
    }
    Ok(normalize_etag(&etag))
}
