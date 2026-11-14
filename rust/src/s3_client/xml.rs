use super::*;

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

pub fn parse_list_objects_page_xml(xml: &str, _bucket: &str) -> Result<S3ObjectPage, String> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut records = Vec::new();
    let mut is_truncated = false;
    let mut next_token: Option<String> = None;

    // Depth inside `<Contents>`:
    // 0 = outside `<Contents>`
    // 1 = directly inside `<Contents>`
    // 2 = inside a direct child of `<Contents>` (`Key`, `Size`, `ETag`, `LastModified`, etc.)
    // >2 = inside nested descendants (e.g. `<Owner><ID>`)
    let mut contents_depth: usize = 0;
    // Depth inside `<CommonPrefixes>` so nested tags are never mistaken for top-level fields.
    let mut common_prefixes_depth: usize = 0;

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
                if contents_depth == 0 && common_prefixes_depth == 0 {
                    if name == "Contents" {
                        contents_depth = 1;
                        active_field = ActiveField::None;
                        cur_key.clear();
                        cur_size.clear();
                        cur_etag.clear();
                        cur_last_modified.clear();
                    } else if name == "CommonPrefixes" {
                        common_prefixes_depth = 1;
                        active_field = ActiveField::None;
                    } else if name == "IsTruncated" {
                        active_field = ActiveField::TopIsTruncated;
                        cur_top_text.clear();
                    } else if name == "NextContinuationToken" {
                        active_field = ActiveField::TopNextContinuationToken;
                        cur_top_text.clear();
                    } else {
                        active_field = ActiveField::None;
                    }
                } else if contents_depth > 0 {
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
                } else if common_prefixes_depth > 0 {
                    common_prefixes_depth += 1;
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if contents_depth == 1 {
                    match name {
                        "Key" => cur_key.clear(),
                        "Size" => cur_size.clear(),
                        "ETag" => cur_etag.clear(),
                        "LastModified" => cur_last_modified.clear(),
                        _ => {}
                    }
                } else if contents_depth == 0 && common_prefixes_depth == 0 {
                    if name == "IsTruncated" {
                        is_truncated = false;
                    } else if name == "NextContinuationToken" {
                        next_token = None;
                    }
                }
            }
            Ok(Event::Text(t)) => {
                let target = match active_field {
                    ActiveField::ContentsKey if contents_depth == 2 => Some(&mut cur_key),
                    ActiveField::ContentsSize if contents_depth == 2 => Some(&mut cur_size),
                    ActiveField::ContentsETag if contents_depth == 2 => Some(&mut cur_etag),
                    ActiveField::ContentsLastModified if contents_depth == 2 => {
                        Some(&mut cur_last_modified)
                    }
                    ActiveField::TopIsTruncated | ActiveField::TopNextContinuationToken
                        if contents_depth == 0 && common_prefixes_depth == 0 =>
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
                let target = match active_field {
                    ActiveField::ContentsKey if contents_depth == 2 => Some(&mut cur_key),
                    ActiveField::ContentsSize if contents_depth == 2 => Some(&mut cur_size),
                    ActiveField::ContentsETag if contents_depth == 2 => Some(&mut cur_etag),
                    ActiveField::ContentsLastModified if contents_depth == 2 => {
                        Some(&mut cur_last_modified)
                    }
                    ActiveField::TopIsTruncated | ActiveField::TopNextContinuationToken
                        if contents_depth == 0 && common_prefixes_depth == 0 =>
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
                let target = match active_field {
                    ActiveField::ContentsKey if contents_depth == 2 => Some(&mut cur_key),
                    ActiveField::ContentsSize if contents_depth == 2 => Some(&mut cur_size),
                    ActiveField::ContentsETag if contents_depth == 2 => Some(&mut cur_etag),
                    ActiveField::ContentsLastModified if contents_depth == 2 => {
                        Some(&mut cur_last_modified)
                    }
                    ActiveField::TopIsTruncated | ActiveField::TopNextContinuationToken
                        if contents_depth == 0 && common_prefixes_depth == 0 =>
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
                if contents_depth > 0 {
                    if contents_depth == 2 {
                        active_field = ActiveField::None;
                    } else if contents_depth == 1 && name == "Contents" {
                        contents_depth = 0;
                        active_field = ActiveField::None;
                        if validate_object_key(&cur_key).is_ok() {
                            let key = normalize_object_key(&cur_key).to_string();
                            let size_bytes = cur_size.trim().parse::<u64>().unwrap_or(0);
                            let etag = normalize_etag(&cur_etag);
                            let last_modified = DateTime::parse_from_rfc3339(cur_last_modified.trim())
                                .ok()
                                .map(|dt| dt.with_timezone(&Utc).timestamp_millis())
                                .unwrap_or_else(|| DateTime::<Utc>::UNIX_EPOCH.timestamp_millis());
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
                        continue;
                    }
                    contents_depth = contents_depth.saturating_sub(1);
                } else if common_prefixes_depth > 0 {
                    common_prefixes_depth = common_prefixes_depth.saturating_sub(1);
                } else if active_field == ActiveField::TopIsTruncated && name == "IsTruncated" {
                    is_truncated = cur_top_text.trim().eq_ignore_ascii_case("true");
                    active_field = ActiveField::None;
                } else if active_field == ActiveField::TopNextContinuationToken
                    && name == "NextContinuationToken"
                {
                    if !cur_top_text.is_empty() {
                        next_token = Some(cur_top_text.clone());
                    }
                    active_field = ActiveField::None;
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    let next_continuation_token = if is_truncated {
        next_token.filter(|t| !t.is_empty())
    } else {
        None
    };

    Ok(S3ObjectPage {
        objects: records,
        next_continuation_token,
    })
}

pub fn parse_list_objects_xml(xml: &str, bucket: &str) -> Result<Vec<S3ObjectRecord>, String> {
    Ok(parse_list_objects_page_xml(xml, bucket)?.objects)
}

/// Returns the `NextContinuationToken` if the listing is truncated, else `None`.
pub fn parse_next_continuation_token(xml: &str) -> Option<String> {
    parse_list_objects_page_xml(xml, "")
        .ok()
        .and_then(|page| page.next_continuation_token)
}

pub fn parse_list_buckets_xml(xml: &str) -> Result<Vec<String>, String> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut buckets = Vec::new();
    let mut bucket_depth: usize = 0;
    let mut in_name = false;
    let mut cur_name = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if bucket_depth == 0 {
                    if name == "Bucket" {
                        bucket_depth = 1;
                        in_name = false;
                        cur_name.clear();
                    }
                } else {
                    bucket_depth += 1;
                    if bucket_depth == 2 && name == "Name" {
                        in_name = true;
                        cur_name.clear();
                    } else {
                        in_name = false;
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                if bucket_depth == 1 && e.local_name().as_ref() == "Name" {
                    cur_name.clear();
                }
            }
            Ok(Event::Text(t)) if in_name && bucket_depth == 2 => {
                cur_name.push_str(&t.xml10_content());
            }
            Ok(Event::CData(c)) if in_name && bucket_depth == 2 => {
                cur_name.push_str(&c);
            }
            Ok(Event::GeneralRef(r)) if in_name && bucket_depth == 2 => {
                append_xml_general_ref(&mut cur_name, &r);
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if bucket_depth > 0 {
                    if bucket_depth == 2 {
                        in_name = false;
                        bucket_depth = 1;
                    } else if bucket_depth == 1 && name == "Bucket" {
                        bucket_depth = 0;
                        in_name = false;
                        let trimmed = cur_name.trim();
                        if !trimmed.is_empty() {
                            buckets.push(trimmed.to_string());
                        }
                    } else {
                        bucket_depth = bucket_depth.saturating_sub(1);
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    Ok(buckets)
}
