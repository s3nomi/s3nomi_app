use super::*;

#[test]
fn test_aws_sigv4_signing_determinism() {
    let client = S3HttpClient::new(
        "http://127.0.0.1:8080".to_string(),
        "AKIA_TEST_KEY".to_string(),
        "SECRET_TEST_KEY".to_string(),
    );

    assert!(client.is_configured());

    let fixed_time = DateTime::parse_from_rfc3339("2026-10-11T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    let headers = client.sign_request(
        "PUT",
        "/my-bucket/photo.jpg",
        "",
        &[("x-s3nomi-sync", "true")],
        b"test_payload_bytes",
        Some(fixed_time),
    );

    assert!(headers.contains_key("authorization"));
    assert!(headers.contains_key("x-amz-date"));
    assert!(headers.contains_key("x-amz-content-sha256"));

    let auth = headers.get("authorization").unwrap().to_str().unwrap();
    assert!(auth.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/20261011/us-east-1/s3/aws4_request"
    ));
    assert!(auth.contains("SignedHeaders="));
    assert!(auth.contains("Signature="));
}

#[test]
fn test_uri_encoding_and_xml_unescape() {
    assert_eq!(object_path("b", "a b/c&d~.txt"), "/b/a%20b/c%26d~.txt");
    let xml = "<ListBucketResult><Contents><Key>file&amp;name &lt;1&gt;.txt</Key><Size>1</Size></Contents></ListBucketResult>";
    let recs = parse_list_objects_xml(xml, "b").unwrap();
    assert_eq!(recs[0].key, "file&name <1>.txt");
}

#[test]
fn test_parse_list_objects_and_buckets_xml() {
    let xml_objects = r#"
    <ListBucketResult>
        <Name>test-bucket</Name>
        <Contents>
            <Key>documents/report.pdf</Key>
            <Size>2048</Size>
            <ETag>"abc123etag"</ETag>
        </Contents>
        <Contents>
            <Key>photos/</Key>
            <Size>0</Size>
            <ETag>"folderetag"</ETag>
        </Contents>
    </ListBucketResult>
    "#;

    let records = parse_list_objects_xml(xml_objects, "test-bucket").unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].key, "documents/report.pdf");
    assert_eq!(records[0].size_bytes, 2048);
    assert_eq!(records[0].etag, "abc123etag");
    assert_eq!(records[0].data_map, "spooled");
    assert_eq!(records[1].key, "photos/");
    assert_eq!(records[1].size_bytes, 0);
    assert_eq!(records[1].data_map, "spooled");

    let xml_buckets = r#"
    <ListAllMyBucketsResult>
        <Buckets>
            <Bucket>
                <Name>vault-primary</Name>
                <CreationDate>2026-10-11T00:00:00Z</CreationDate>
            </Bucket>
            <Bucket>
                <Name>vault-backup</Name>
                <CreationDate>2026-10-11T00:00:00Z</CreationDate>
            </Bucket>
        </Buckets>
    </ListAllMyBucketsResult>
    "#;

    let buckets = parse_list_buckets_xml(xml_buckets).unwrap();
    assert_eq!(buckets, vec!["vault-primary", "vault-backup"]);

    // Malformed, truncated, or wrong-root XML must return Err instead of silently succeeding
    let malformed_obj_xml = "<ListBucketResult><Contents><Key>unclosed_content";
    assert!(parse_list_objects_xml(malformed_obj_xml, "b").is_err());
    assert!(parse_list_objects_xml(
        "<Contents><Key>missing_root.txt</Key><Size>1</Size></Contents>",
        "b"
    )
    .is_err());

    let empty_key_xml =
        "<ListBucketResult><Contents><Key></Key><Size>0</Size></Contents></ListBucketResult>";
    assert_eq!(parse_list_objects_xml(empty_key_xml, "b").unwrap().len(), 0);

    let malformed_b_xml = "<ListAllMyBucketsResult><Buckets><Bucket><Name>unclosed_bucket";
    assert!(parse_list_buckets_xml(malformed_b_xml).is_err());
    assert!(parse_list_buckets_xml("<Bucket><Name>missing_root</Name></Bucket>").is_err());

    let empty_b_name_xml = "<ListAllMyBucketsResult><Buckets><Bucket><Name>   </Name></Bucket></Buckets></ListAllMyBucketsResult>";
    assert_eq!(parse_list_buckets_xml(empty_b_name_xml).unwrap().len(), 0);
}

#[test]
fn test_parse_list_objects_preserves_last_modified() {
    let xml = r#"<ListBucketResult>
        <Contents><Key>a.txt</Key><LastModified>2024-01-02T03:04:05.000Z</LastModified><Size>1</Size></Contents>
        <Contents><Key>b.txt</Key><LastModified>2024-01-02T03:04:05+02:00</LastModified><Size>1</Size></Contents>
        <Contents><Key>c.txt</Key><LastModified>not-a-date</LastModified><Size>1</Size></Contents>
        <Contents><Key>d.txt</Key><Size>1</Size></Contents>
    </ListBucketResult>"#;
    let recs = parse_list_objects_xml(xml, "b").unwrap();

    assert_eq!(recs[0].last_modified, 1_704_164_645_000);
    // +02:00 offset is normalised to UTC (two hours earlier).
    assert_eq!(recs[1].last_modified, 1_704_164_645_000 - 2 * 3_600_000);
    // Malformed / missing tags fall back to UNIX_EPOCH (0) instead of fabricating Utc::now().
    for rec in &recs[2..] {
        assert_eq!(
            rec.last_modified,
            DateTime::<Utc>::UNIX_EPOCH.timestamp_millis()
        );
        assert_eq!(rec.last_modified, 0);
    }
}

#[test]
fn test_quick_xml_namespaces_attributes_cdata_comments_and_nested_scopes() {
    let namespaced_objects_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
    <s3:ListBucketResult xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/" version="2">
        <!-- <s3:Contents><s3:Key>commented_out.txt</s3:Key><s3:Size>999</s3:Size></s3:Contents> -->
        <s3:IsTruncated attr="flag">true</s3:IsTruncated>
        <s3:NextContinuationToken encoding="url"><![CDATA[token/with<special>&chars]]></s3:NextContinuationToken>
        <s3:CommonPrefixes>
            <s3:Prefix>sub/</s3:Prefix>
            <s3:IsTruncated>false</s3:IsTruncated>
            <s3:NextContinuationToken>wrong-nested-token</s3:NextContinuationToken>
        </s3:CommonPrefixes>
        <s3:Contents xmlns="http://s3.amazonaws.com/doc/2006-03-01/" id="item-1">
            <s3:Owner>
                <s3:ID>owner-id</s3:ID>
                <s3:Key>nested-owner-key-must-be-ignored.txt</s3:Key>
                <s3:Size>999999</s3:Size>
            </s3:Owner>
            <s3:Key type="str"><![CDATA[folder/cdata </Key> & <Contents> name.bin]]></s3:Key>
            <s3:Size unit="bytes">4096</s3:Size>
            <s3:ETag>&quot;cdata-etag-1&quot;</s3:ETag>
            <s3:LastModified>2026-03-29T12:00:00Z</s3:LastModified>
        </s3:Contents>
    </s3:ListBucketResult>"#;

    let page = parse_list_objects_page_xml(namespaced_objects_xml, "b").unwrap();
    assert_eq!(
        page.next_continuation_token.as_deref(),
        Some("token/with<special>&chars")
    );
    assert_eq!(page.objects.len(), 1);
    assert_eq!(
        page.objects[0].key,
        "folder/cdata </Key> & <Contents> name.bin"
    );
    assert_eq!(page.objects[0].size_bytes, 4096);
    assert_eq!(page.objects[0].etag, "cdata-etag-1");
    assert_eq!(page.objects[0].last_modified, 1_774_785_600_000);

    let namespaced_buckets_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
    <ns:ListAllMyBucketsResult xmlns:ns="http://s3.amazonaws.com/doc/2006-03-01/">
        <!-- <ns:Bucket><ns:Name>commented_bucket</ns:Name></ns:Bucket> -->
        <ns:Owner>
            <ns:ID>owner-1</ns:ID>
            <ns:Name>owner_name_outside_bucket</ns:Name>
        </ns:Owner>
        <ns:Buckets>
            <ns:Bucket region="us-east-1">
                <ns:Metadata><ns:Name>nested_meta_name</ns:Name></ns:Metadata>
                <ns:Name><![CDATA[alpha_vault]]></ns:Name>
                <ns:CreationDate>2026-03-29T00:00:00Z</ns:CreationDate>
            </ns:Bucket>
            <ns:Bucket id="2">
                <ns:Name>beta_vault</ns:Name>
            </ns:Bucket>
        </ns:Buckets>
    </ns:ListAllMyBucketsResult>"#;

    let (buckets, parsed_owner) =
        parse_list_buckets_xml_with_owner(namespaced_buckets_xml).unwrap();
    assert_eq!(buckets, vec!["alpha_vault", "beta_vault"]);
    assert_eq!(parsed_owner.as_deref(), Some("owner-1"));

    // 29.38: list_buckets_with_quota falls back to <Owner><ID> when x-s3nomi-tenant-id is omitted,
    // prefers x-s3nomi-tenant-id when present, and ignores 64-char AWS canonical user IDs (> 63 bytes).
    let owner_fallback_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
    <ListAllMyBucketsResult>
        <Owner><ID>mytenant</ID><DisplayName>mytenant</DisplayName></Owner>
        <Buckets><Bucket><Name>vault-1</Name></Bucket></Buckets>
    </ListAllMyBucketsResult>"#;
    let aws_64hex_owner_xml = format!(
        "<ListAllMyBucketsResult><Owner><ID>{}</ID></Owner><Buckets/></ListAllMyBucketsResult>",
        "a".repeat(64)
    );
    let (ep_owner, _tx_owner) = spawn_mock_s3_server(vec![
        (200, vec![], owner_fallback_xml.as_bytes().to_vec()),
        (
            200,
            vec![("x-s3nomi-tenant-id", "hdr-tenant")],
            owner_fallback_xml.as_bytes().to_vec(),
        ),
        (200, vec![], aws_64hex_owner_xml.into_bytes()),
    ]);
    let cli_owner = S3HttpClient::new(ep_owner, "ak".into(), "sk".into());
    let (b1, q1) = cli_owner.list_buckets_with_quota().unwrap();
    assert_eq!(b1, vec!["vault-1"]);
    assert_eq!(q1.tenant_id.as_deref(), Some("mytenant"));

    let (_b2, q2) = cli_owner.list_buckets_with_quota().unwrap();
    assert_eq!(q2.tenant_id.as_deref(), Some("hdr-tenant"));

    let (_b3, q3) = cli_owner.list_buckets_with_quota().unwrap();
    assert_eq!(q3.tenant_id, None);
}

#[test]
fn test_s3_client_list_objects_paged_yields_each_page_and_can_abort() {
    let page = |key: &str, token: Option<&str>| {
        let trunc = match token {
            Some(t) => format!(
                "<IsTruncated>true</IsTruncated><NextContinuationToken>{}</NextContinuationToken>",
                t
            ),
            None => "<IsTruncated>false</IsTruncated>".to_string(),
        };
        format!(
            "<ListBucketResult><Contents><Key>{}</Key><Size>1</Size></Contents>{}</ListBucketResult>",
            key, trunc
        )
        .into_bytes()
    };

    let (ep, _tx) = spawn_mock_s3_server(vec![
        (200, vec![], page("p1.txt", Some("t1"))),
        (200, vec![], page("p2.txt", None)),
    ]);
    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
    let mut pages: Vec<Vec<String>> = Vec::new();
    client
        .list_objects_paged("b1", "", |p| {
            pages.push(p.into_iter().map(|r| r.key).collect());
            Ok(())
        })
        .unwrap();
    assert_eq!(
        pages,
        vec![vec!["p1.txt".to_string()], vec!["p2.txt".to_string()]]
    );

    // An Err from the callback aborts before the next page is requested.
    let (ep2, _tx2) = spawn_mock_s3_server(vec![
        (200, vec![], page("p1.txt", Some("t1"))),
        (200, vec![], page("p2.txt", None)),
    ]);
    let client2 = S3HttpClient::new(ep2, "ak".to_string(), "sk".to_string());
    let mut calls = 0;
    let err = client2
        .list_objects_paged("b1", "", |_| {
            calls += 1;
            Err(crate::errors::S3nomiError::internal("stop"))
        })
        .unwrap_err();
    assert_eq!(err, "stop");
    assert_eq!(calls, 1);
}

#[test]
fn test_s3_client_success_responses_with_bodies_are_consumed() {
    // delete_object must tolerate non-empty 200/204 success bodies.
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (200, vec![], b"<DeleteResult/>".to_vec()),
        (204, vec![], b"ignored".to_vec()),
    ]);
    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
    assert!(client.delete_object("b1", "k1").is_ok());
    assert!(client.delete_object("b1", "k2").is_ok());
}

pub(crate) type MockS3Response = (u16, Vec<(&'static str, &'static str)>, Vec<u8>);

pub(crate) fn spawn_mock_s3_server(
    responses: Vec<MockS3Response>,
) -> (String, std::sync::mpsc::Sender<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();

    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut queue = std::collections::VecDeque::from(responses);
        while !queue.is_empty() {
            if rx.try_recv().is_ok() {
                break;
            }
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.starts_with("GET /metrics ") {
                    let next_is_metrics = queue
                        .front()
                        .map(|(_, _, b)| {
                            let s = String::from_utf8_lossy(b);
                            s.contains("s3nomi_") || s.starts_with("# ")
                        })
                        .unwrap_or(false);
                    if !next_is_metrics {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        continue;
                    }
                }
                if req_str.starts_with("GET /_s3nomi/manifest/") {
                    let next_is_head_or_xml = queue
                        .front()
                        .map(|(st, _, b)| {
                            (*st == 200 && b.is_empty())
                                || b.starts_with(b"<List")
                                || b.starts_with(b"<?xml")
                        })
                        .unwrap_or(true);
                    if next_is_head_or_xml {
                        let resp = "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        continue;
                    }
                }
                let Some((status, headers, body)) = queue.pop_front() else {
                    break;
                };
                let status_text = match status {
                    200 => "200 OK",
                    204 => "204 No Content",
                    400 => "400 Bad Request",
                    401 => "401 Unauthorized",
                    403 => "403 Forbidden",
                    404 => "404 Not Found",
                    408 => "408 Request Timeout",
                    409 => "409 Conflict",
                    429 => "429 Too Many Requests",
                    501 => "501 Not Implemented",
                    503 => "503 Service Unavailable",
                    _ => "500 Internal Server Error",
                };
                let mut header_str = String::new();
                for (k, v) in headers {
                    header_str.push_str(&format!("{}: {}\r\n", k, v));
                }
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
                    status_text,
                    body.len(),
                    header_str
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        }
    });

    (format!("http://127.0.0.1:{}", port), tx)
}

#[test]
fn test_s3_client_is_configured_and_edge_cases() {
    let c1 = S3HttpClient::new("".to_string(), "ak".to_string(), "sk".to_string());
    assert!(!c1.is_configured());
    let c2 = S3HttpClient::new(
        "http://127.0.0.1".to_string(),
        "".to_string(),
        "sk".to_string(),
    );
    assert!(!c2.is_configured());
    let c3 = S3HttpClient::new(
        "http://127.0.0.1".to_string(),
        "ak".to_string(),
        "".to_string(),
    );
    assert!(!c3.is_configured());
    let c4 = S3HttpClient::new(
        "http://127.0.0.1".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    assert!(c4.is_configured());

    // HTTPS scheme and no-scheme endpoint host stripping
    let c_https = S3HttpClient::new(
        "https://s3.eu-west-1.amazonaws.com".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    let h_https = c_https.sign_request("GET", "/test", "", &[], &[], None);
    assert!(h_https.contains_key("authorization"));

    let c_noscheme = S3HttpClient::new(
        "127.0.0.1:9000".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    let h_noscheme = c_noscheme.sign_request("GET", "/test", "", &[], &[], None);
    assert!(h_noscheme.contains_key("authorization"));

    // PutObjectResult default
    let def_res = PutObjectResult::default();
    assert_eq!(def_res.etag, "");
    assert_eq!(def_res.batch_offset, 0);

    // Canonical URI edge cases
    let h_empty = c4.sign_request("GET", "", "", &[], &[], None);
    assert!(h_empty.contains_key("authorization"));
    let h_rel = c4.sign_request("GET", "bucket/file", "", &[], &[], None);
    assert!(h_rel.contains_key("authorization"));
}

#[test]
fn test_s3_client_put_object_variations() {
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (
            200,
            vec![
                ("etag", "\"etag123\""),
                ("x-amz-meta-datamap", "autonomi://confirmed-map"),
                ("x-amz-meta-batch-offset", "1024"),
                ("x-amz-meta-file-length", "2048"),
            ],
            vec![],
        ),
        (200, vec![("etag", "\"folderetag\"")], vec![]),
        (403, vec![], b"Access Denied: Unencrypted".to_vec()),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    // Standard put with explicit meta headers
    let res1 = client
        .put_object("b1", "file.pdf", b"data".to_vec(), false)
        .unwrap();
    assert_eq!(res1.etag, "etag123");
    assert_eq!(res1.data_map, "autonomi://confirmed-map");
    assert_eq!(res1.batch_offset, 1024);
    assert_eq!(res1.file_length, 2048);

    // Folder marker put without datamap header records "spooled" until committed
    let res2 = client.put_object("b1", "docs/", vec![], true).unwrap();
    assert_eq!(res2.etag, "folderetag");
    assert_eq!(res2.data_map, "spooled");

    // Error status response
    let res3 = client.put_object("b1", "bad.pdf", b"plain".to_vec(), false);
    assert!(res3.is_err());
    assert!(res3.unwrap_err().contains("status 403 Forbidden"));

    // Connection failure
    let bad_client = S3HttpClient::new(
        "http://127.0.0.1:1".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    assert!(bad_client.put_object("b1", "f", vec![], false).is_err());
}

#[test]
fn test_s3_client_empty_file_uses_chacha20_header_not_folder_marker() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut captured = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            captured.push(String::from_utf8_lossy(&buf[..n]).to_lowercase());
            let resp =
                "HTTP/1.1 200 OK\r\nETag: \"e0\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        }
        captured
    });

    let client = S3HttpClient::new(format!("http://{addr}"), "ak".into(), "sk".into());
    let file_res = client.put_object("b1", "empty.txt", vec![], false).unwrap();
    assert_eq!(file_res.data_map, "spooled");

    let folder_res = client.put_object("b1", "subdir/", vec![], false).unwrap();
    assert_eq!(folder_res.data_map, "spooled");

    let reqs = handle.join().unwrap();
    assert!(reqs[0].contains("x-amz-meta-x-amz-key: chacha20-poly1305"));
    assert!(!reqs[0].contains("folder-marker"));
    assert!(reqs[1].contains("x-amz-meta-x-amz-key: folder-marker"));
}

#[test]
fn test_s3_client_get_object_variations() {
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (
            200,
            vec![("content-type", "application/octet-stream")],
            b"downloaded_bytes_123".to_vec(),
        ),
        (404, vec![], b"NoSuchKey".to_vec()),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    let bytes = client.get_object("b1", "file.pdf").unwrap();
    assert_eq!(bytes, b"downloaded_bytes_123");

    let err = client.get_object("b1", "non_existent.pdf");
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("status 404 Not Found"));

    let bad_client = S3HttpClient::new(
        "http://127.0.0.1:1".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    assert!(bad_client.get_object("b1", "f").is_err());
}

#[test]
fn test_s3_client_delete_object_variations() {
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (204, vec![], vec![]),
        (500, vec![], b"Internal Error".to_vec()),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    assert!(client.delete_object("b1", "file.pdf").is_ok());

    let err = client.delete_object("b1", "file.pdf");
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("status 500"));

    let bad_client = S3HttpClient::new(
        "http://127.0.0.1:1".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    assert!(bad_client.delete_object("b1", "f").is_err());
}

#[test]
fn test_s3_client_list_objects_variations() {
    let xml = r#"<ListBucketResult><Contents><Key>k1</Key><Size>10</Size><ETag>"e1"</ETag></Contents></ListBucketResult>"#;
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (200, vec![], xml.as_bytes().to_vec()),
        (500, vec![], b"Listing Error".to_vec()),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    let list = client.list_objects("b1", "prefix/").unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].key, "k1");

    let err = client.list_objects("b1", "");
    assert!(err.is_err());

    let bad_client = S3HttpClient::new(
        "http://127.0.0.1:1".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    assert!(bad_client.list_objects("b1", "").is_err());
}

#[test]
fn test_s3_client_list_objects_paginates() {
    let page1 = r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok/1==</NextContinuationToken><Contents><Key>a</Key><Size>1</Size></Contents></ListBucketResult>"#;
    let page2 = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>b</Key><Size>2</Size></Contents></ListBucketResult>"#;
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (200, vec![], page1.as_bytes().to_vec()),
        (200, vec![], page2.as_bytes().to_vec()),
    ]);
    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
    let list = client.list_objects("b1", "").unwrap();
    assert_eq!(
        list.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(),
        vec!["a", "b"]
    );

    assert_eq!(
        parse_next_continuation_token("<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>t</NextContinuationToken></ListBucketResult>"),
        Some("t".to_string())
    );
    assert_eq!(
        parse_next_continuation_token(
            "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
        ),
        None
    );
    assert_eq!(parse_next_continuation_token("<ListBucketResult/>"), None);
}

#[test]
fn test_sign_request_host_excludes_base_path() {
    let a = S3HttpClient::new(
        "https://api.gateway.com/s3-api".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    let b = S3HttpClient::new(
        "https://api.gateway.com".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    let now = Some(Utc::now());
    let ha = a.sign_request("GET", "/b", "", &[], &[], now);
    let hb = b.sign_request("GET", "/b", "", &[], &[], now);
    // Same host authority => identical signatures.
    assert_eq!(ha.get("authorization"), hb.get("authorization"));
}

#[test]
fn test_s3_client_bucket_management_variations() {
    let list_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>b_test</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
    let objs_xml = r#"<ListBucketResult><Contents><Key>obj1.bin</Key><Size>10</Size></Contents></ListBucketResult>"#;
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (200, vec![], list_xml.as_bytes().to_vec()),
        (500, vec![], b"Bucket Error".to_vec()),
        // 1. list_objects on unmaterialized lazy bucket (404 NoSuchBucket) -> empty Ok
        (
            404,
            vec![],
            b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(),
        ),
        // 2. delete_all_objects_in_bucket on unmaterialized lazy bucket with no extra keys -> 0 deleted
        (
            404,
            vec![],
            b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(),
        ),
        // 3. delete_all_objects_in_bucket with remote object + extra local object -> 2 deleted
        (200, vec![], objs_xml.as_bytes().to_vec()),
        (204, vec![], vec![]),
        (204, vec![], vec![]),
        // 4. delete_all_objects_in_bucket when delete_object fails -> returns Err
        (200, vec![], objs_xml.as_bytes().to_vec()),
        (500, vec![], b"DeleteObject Error".to_vec()),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    // list_buckets
    let b = client.list_buckets().unwrap();
    assert_eq!(b, vec!["b_test"]);
    assert!(client.list_buckets().is_err());

    // list_objects on 404 NoSuchBucket returns empty Vec
    let lazy_list = client.list_objects("lazy-b", "").unwrap();
    assert!(lazy_list.is_empty());

    // delete_all_objects_in_bucket on unmaterialized bucket
    assert_eq!(
        client.delete_all_objects_in_bucket("lazy-b", &[]).unwrap(),
        0
    );

    // delete_all_objects_in_bucket merges remote + extra keys and deletes all
    let deleted = client
        .delete_all_objects_in_bucket("del-b", &["/extra.bin".to_string(), "obj1.bin".to_string()])
        .unwrap();
    assert_eq!(deleted, 2);

    // delete_all_objects_in_bucket propagates delete_object failure
    let del_err = client.delete_all_objects_in_bucket("del-b", &[]);
    assert!(del_err.is_err());
    assert!(del_err.unwrap_err().contains("status 500"));

    // network failures
    let bad = S3HttpClient::new(
        "http://127.0.0.1:1".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    assert!(bad.list_buckets().is_err());
    assert!(bad.delete_all_objects_in_bucket("b", &[]).is_err());
}

#[test]
fn test_s3_client_head_object_variations() {
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (
            200,
            vec![
                ("etag", "\"etag-head-1\""),
                (
                    "x-amz-meta-datamap",
                    "autonomi://{\"chunks\":[\"head123\"]}",
                ),
                ("x-amz-meta-batch-offset", "4096"),
                ("x-amz-meta-file-length", "8192"),
            ],
            vec![],
        ),
        (200, vec![], vec![]),
        (404, vec![], b"NoSuchKey".to_vec()),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    // Full metadata
    let head1 = client.head_object("bucket1", "doc.pdf").unwrap();
    assert_eq!(head1.key, "doc.pdf");
    assert_eq!(head1.etag, "etag-head-1");
    assert_eq!(head1.data_map, "autonomi://{\"chunks\":[\"head123\"]}");
    assert_eq!(head1.batch_offset, 4096);
    assert_eq!(head1.file_length, 8192);

    // Minimal metadata defaults
    let head2 = client.head_object("bucket1", "empty.pdf").unwrap();
    assert_eq!(head2.key, "empty.pdf");
    assert_eq!(head2.etag, "");
    assert_eq!(head2.data_map, "");
    assert_eq!(head2.batch_offset, 0);
    assert_eq!(head2.file_length, 0);

    // 404 error
    let head_err = client.head_object("bucket1", "missing.pdf");
    assert!(head_err.is_err());
    assert!(head_err.unwrap_err().contains("status 404"));

    // Unreachable network
    let bad = S3HttpClient::new(
        "http://127.0.0.1:1".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    assert!(bad.head_object("bucket1", "any").is_err());
}

#[test]
fn test_s3_client_put_and_delete_retry_slowdown_and_fallbacks() {
    let (ep, _tx) = spawn_mock_s3_server(vec![
        // PUT: SlowDown 503 then 200 OK
        (
            503,
            vec![],
            b"SlowDown: Please reduce your request rate.".to_vec(),
        ),
        (200, vec![("etag", "\"retry_etag\"")], vec![]),
        // PUT: Sync with no datamap header -> empty data_map
        (200, vec![], vec![]),
        // PUT: Async with no datamap header -> "spooled"
        (200, vec![], vec![]),
        // DELETE object: 503 Rate limit then 204
        (503, vec![], b"Rate limit exceeded".to_vec()),
        (204, vec![], vec![]),
        // DELETE object: 404 (idempotent success)
        (404, vec![], b"NoSuchKey".to_vec()),
        // DELETE object: 503 Server busy then 204
        (503, vec![], b"Server busy".to_vec()),
        (204, vec![], vec![]),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    // PUT with retry
    let put_retry = client
        .put_object("b1", "retry.dat", b"abc".to_vec(), false)
        .unwrap();
    assert_eq!(put_retry.etag, "retry_etag");

    // PUT sync without header
    let put_sync = client
        .put_object("b1", "sync.dat", b"abc".to_vec(), true)
        .unwrap();
    assert_eq!(put_sync.data_map, "");

    // PUT async without header
    let put_async = client
        .put_object("b1", "async.dat", b"abc".to_vec(), false)
        .unwrap();
    assert_eq!(put_async.data_map, "spooled");

    // DELETE object with retry
    assert!(client.delete_object("b1", "retry.dat").is_ok());

    // DELETE object 404
    assert!(client.delete_object("b1", "not_there.dat").is_ok());

    // DELETE object with Server busy retry
    assert!(client.delete_object("b1", "busy.dat").is_ok());
}

#[test]
fn test_s3_client_list_get_head_retry_on_slowdown() {
    let page1_xml = r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-2</NextContinuationToken><Contents><Key>a.txt</Key><Size>1</Size></Contents></ListBucketResult>"#;
    let page2_xml = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>b.txt</Key><Size>2</Size></Contents></ListBucketResult>"#;
    let buckets_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>b1</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
    let (ep, _tx) = spawn_mock_s3_server(vec![
        // List page 1: 503 SlowDown then 200 OK
        (503, vec![], b"SlowDown".to_vec()),
        (200, vec![], page1_xml.as_bytes().to_vec()),
        // List page 2: 429 Rate limit then 200 OK
        (429, vec![], b"Rate limit".to_vec()),
        (200, vec![], page2_xml.as_bytes().to_vec()),
        // HEAD: 503 SlowDown then 200 OK (HEAD responses have no body)
        (503, vec![], vec![]),
        (200, vec![("etag", "\"h-etag\"")], vec![]),
        // GET: 503 Server busy then 200 OK
        (503, vec![], b"Server busy".to_vec()),
        (200, vec![], b"hello".to_vec()),
        // ListBuckets: 503 SlowDown then 200 OK
        (503, vec![], b"SlowDown".to_vec()),
        (200, vec![], buckets_xml.as_bytes().to_vec()),
        // delete_all_objects_in_bucket: ListObjectsV2 429 Rate limit then 404 NoSuchBucket
        (429, vec![], b"Rate limit".to_vec()),
        (
            404,
            vec![],
            b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(),
        ),
        // delete_object: 503 Server busy then 204 No Content
        (503, vec![], b"Server busy".to_vec()),
        (204, vec![], vec![]),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
    let objs = client.list_objects("b1", "").unwrap();
    assert_eq!(objs.len(), 2);
    assert_eq!(objs[0].key, "a.txt");
    assert_eq!(objs[1].key, "b.txt");

    let head = client.head_object("b1", "a.txt").unwrap();
    assert_eq!(head.etag, "h-etag");

    let data = client.get_object("b1", "a.txt").unwrap();
    assert_eq!(data, b"hello");

    let buckets = client.list_buckets().unwrap();
    assert_eq!(buckets, vec!["b1".to_string()]);
    assert_eq!(
        client
            .delete_all_objects_in_bucket("b2", &["k.txt".to_string()])
            .unwrap(),
        1
    );
}

#[test]
fn test_s3_client_new_trims_whitespace_and_xml_strips_leading_slashes() {
    let client = S3HttpClient::new(
        "  http://127.0.0.1:8080/  ".to_string(),
        "  ak-test  ".to_string(),
        "  sk-test  ".to_string(),
    );
    assert_eq!(client.endpoint, "http://127.0.0.1:8080");
    assert_eq!(client.access_key, "ak-test");
    assert_eq!(client.secret_key.as_str(), "sk-test");
    let debug_str = format!("{:?}", client);
    assert!(debug_str.contains("***REDACTED***"));
    assert!(!debug_str.contains("sk-test"));
    let mut zeroize_client = client.clone();
    zeroize_client.zeroize();
    assert!(zeroize_client.secret_key.is_empty());
    assert!(zeroize_client.access_key.is_empty());

    let clean_client = S3HttpClient::new(
        "http://127.0.0.1:8080".to_string(),
        "ak-test".to_string(),
        "sk-test".to_string(),
    );
    let fixed_dt = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let headers = client.sign_request("GET", "/bucket/key", "", &[], b"", Some(fixed_dt));
    let clean_headers =
        clean_client.sign_request("GET", "/bucket/key", "", &[], b"", Some(fixed_dt));
    assert_eq!(
        headers.get(reqwest::header::AUTHORIZATION).unwrap(),
        clean_headers.get(reqwest::header::AUTHORIZATION).unwrap()
    );

    let xml = r#"<ListBucketResult>
        <Contents><Key>/folder/item.txt</Key><Size>10</Size></Contents>
        <Contents><Key>///</Key><Size>0</Size></Contents>
        <Contents><Key>.</Key><Size>0</Size></Contents>
        <Contents><Key>...</Key><Size>0</Size></Contents>
        <Contents><Key>./evil.txt</Key><Size>99</Size></Contents>
        <Contents><Key>folder/./evil.txt</Key><Size>99</Size></Contents>
        <Contents><Key>../evil.txt</Key><Size>99</Size></Contents>
        <Contents><Key>folder/../../etc/passwd</Key><Size>99</Size></Contents>
        <Contents><Key>folder\..\evil.txt</Key><Size>99</Size></Contents>
        <Contents><Key>folder/report..v2.txt</Key><Size>20</Size></Contents>
        <Contents><Key>bad&#127;key.txt</Key><Size>20</Size></Contents>
        <Contents><Key>folder/report_v2.txt</Key><Size>20</Size></Contents>
    </ListBucketResult>"#;
    let records = parse_list_objects_xml(xml, "b1").unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].key, "folder/item.txt");
    assert_eq!(records[1].key, "folder/report_v2.txt");
}

#[test]
fn test_s3_client_list_objects_page_and_fetch_metrics() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut captured = Vec::new();
        for step in 0..5 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            captured.push(req.clone());
            let (status, body) = match step {
                0 => (
                    "200 OK",
                    "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>t2</NextContinuationToken><Contents><Key>k1.bin</Key><Size>8</Size></Contents></ListBucketResult>",
                ),
                1 => ("404 Not Found", "<Error><Code>NoSuchBucket</Code></Error>"),
                2 => ("403 Forbidden", "<Error><Code>AccessDenied</Code></Error>"),
                3 => ("200 OK", "s3nomi_spool_used_bytes 1024\ns3nomi_spool_max_bytes 4096\n"),
                _ => ("401 Unauthorized", "# Unauthorized\n"),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
        captured
    });

    let client = S3HttpClient::new(format!("http://{addr}"), "ak".into(), "sk".into());

    // 1. list_objects_page with max_keys=1 and continuation token returns parsed page
    let page = client.list_objects_page("b1", Some("t1"), 1).unwrap();
    assert_eq!(page.objects.len(), 1);
    assert_eq!(page.objects[0].key, "k1.bin");
    assert_eq!(page.next_continuation_token, Some("t2".to_string()));

    // 2. list_objects_page on 404 NoSuchBucket returns empty page
    let empty_page = client.list_objects_page("lazy-b", None, 1).unwrap();
    assert!(empty_page.objects.is_empty());
    assert!(empty_page.next_continuation_token.is_none());

    // 3. list_objects_page on 403 AccessDenied returns Err
    let denied = client.list_objects_page("other-tenant-b", None, 1);
    assert!(denied.is_err());
    assert!(denied.unwrap_err().contains("403 Forbidden"));

    // 4. fetch_metrics with Bearer token sends Authorization header
    let (status_ok, body_ok) = client
        .fetch_metrics(Some("  secret-metrics-tok  "))
        .unwrap();
    assert_eq!(status_ok, 200);
    assert!(body_ok.contains("s3nomi_spool_used_bytes 1024"));

    // 5. fetch_metrics without token returns 401 status without failing transport
    let (status_unauth, _) = client.fetch_metrics(None).unwrap();
    assert_eq!(status_unauth, 401);

    let reqs = handle.join().unwrap();
    assert!(reqs[0].starts_with("GET /b1?continuation-token=t1&list-type=2&max-keys=1 HTTP"));
    assert!(reqs[1].starts_with("GET /lazy-b?list-type=2&max-keys=1 HTTP"));
    assert!(reqs[3]
        .to_ascii_lowercase()
        .contains("authorization: bearer secret-metrics-tok"));
    assert!(!reqs[4].to_ascii_lowercase().contains("authorization:"));

    // 6. fetch_metrics against closed port returns Err
    let bad_client = S3HttpClient::new("http://127.0.0.1:1".into(), "ak".into(), "sk".into());
    assert!(bad_client.fetch_metrics(None).is_err());
}

#[test]
fn test_s3_client_put_object_sync_timeout_downgrades_to_spooled() {
    let timeout_400_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>RequestTimeout</Code><Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message></Error>"#;
    let timeout_408_msg =
        b"Upload spooled but timed out waiting for decentralized Autonomi commit".to_vec();
    let invalid_req_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>InvalidRequest</Code><Message>Invalid S3 key</Message></Error>"#;

    let (ep, _tx) = spawn_mock_s3_server(vec![
        // 1. Sync PUT (is_sync = true) receiving 400 RequestTimeout -> downgraded to "spooled"
        (
            400,
            vec![("etag", "\"spooled-etag-1\"")],
            timeout_400_xml.as_bytes().to_vec(),
        ),
        // 2. Sync PUT (is_sync = true) receiving 408 Request Timeout -> downgraded to "spooled"
        (408, vec![], timeout_408_msg),
        // 3. Async PUT (is_sync = false) receiving 400 RequestTimeout -> remains hard error
        (400, vec![], timeout_400_xml.as_bytes().to_vec()),
        // 4. Sync PUT (is_sync = true) receiving non-timeout 400 InvalidRequest -> hard error
        (400, vec![], invalid_req_xml.as_bytes().to_vec()),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    let sync_400 = client
        .put_object("b1", "/folder/large_sync.bin", vec![0xAA; 512], true)
        .unwrap();
    assert_eq!(sync_400.key, "folder/large_sync.bin");
    assert_eq!(sync_400.etag, "spooled-etag-1");
    assert_eq!(sync_400.data_map, "spooled");
    assert_eq!(sync_400.batch_offset, 0);
    assert_eq!(sync_400.file_length, 512);

    let sync_408 = client
        .put_object("b1", "second_sync.bin", vec![0xBB; 256], true)
        .unwrap();
    assert_eq!(sync_408.key, "second_sync.bin");
    assert_eq!(sync_408.etag, "");
    assert_eq!(sync_408.data_map, "spooled");
    assert_eq!(sync_408.batch_offset, 0);
    assert_eq!(sync_408.file_length, 256);

    let async_400 = client.put_object("b1", "async_fail.bin", vec![0xCC; 64], false);
    assert!(async_400.is_err());
    assert!(async_400.unwrap_err().contains("RequestTimeout"));

    let sync_invalid = client.put_object("b1", "bad_req.bin", vec![0xDD; 64], true);
    assert!(sync_invalid.is_err());
    assert!(sync_invalid.unwrap_err().contains("InvalidRequest"));
}

#[test]
fn test_s3_client_get_bucket_manifest_variations() {
    let manifest_json = r#"[
        {
            "key": "/docs/report.pdf",
            "size": 2048,
            "etag": "\"etag-pdf\"",
            "datamap": "{\"chunks\":[{\"hash\":\"abc123\"}]}",
            "datamap_json": {"chunks":[{"hash":"abc123"}]},
            "batch_offset": 128,
            "file_length": 2048,
            "created_at": "2026-10-12 00:00:00",
            "version_id": null,
            "is_latest": null
        },
        {
            "key": "docs/",
            "size": 0,
            "etag": "\"etag-folder\"",
            "datamap": "{\"chunks\":[]}",
            "datamap_json": {"chunks":[]},
            "batch_offset": 0,
            "file_length": 0,
            "created_at": "2026-10-12 00:00:00"
        },
        {
            "key": "pending.bin",
            "size": 512,
            "etag": "\"etag-pending\"",
            "datamap": "",
            "datamap_json": null,
            "batch_offset": 0,
            "file_length": 512,
            "created_at": "2026-10-12 00:00:00"
        },
        {
            "key": "../evil_traversal.txt",
            "size": 99,
            "etag": "\"etag-evil\"",
            "datamap": "{\"chunks\":[]}"
        }
    ]"#;

    let (ep, _tx) = spawn_mock_s3_server(vec![
        // 1. 200 OK with manifest JSON
        (
            200,
            vec![("content-type", "application/json")],
            manifest_json.as_bytes().to_vec(),
        ),
        // 2. 404 Not Found ("Bucket 'lazy-b' not found for tenant") -> Ok(vec![])
        (
            404,
            vec![],
            b"Bucket 'lazy-b' not found for tenant".to_vec(),
        ),
        // 3. 503 SlowDown then 200 OK with empty manifest
        (
            503,
            vec![],
            b"SlowDown: Rate limit exceeded for tenant".to_vec(),
        ),
        (
            200,
            vec![("content-type", "application/json")],
            b"[]".to_vec(),
        ),
        // 4. 403 Forbidden -> Err
        (403, vec![], b"AccessDenied".to_vec()),
        // 5. 200 OK with malformed JSON -> Err
        (
            200,
            vec![("content-type", "application/json")],
            b"not-valid-json".to_vec(),
        ),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    // Empty bucket name returns empty Vec without making network request
    assert!(client.get_bucket_manifest("   ").unwrap().is_empty());

    // 1. Valid manifest filters invalid keys, strips leading '/' and quotes on etag
    let entries = client.get_bucket_manifest("vault-1").unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].key, "docs/report.pdf");
    assert_eq!(entries[0].size, 2048);
    assert_eq!(entries[0].etag, "etag-pdf");
    assert_eq!(entries[0].datamap, "{\"chunks\":[{\"hash\":\"abc123\"}]}");
    assert_eq!(entries[0].batch_offset, 128);
    assert_eq!(entries[0].file_length, 2048);

    assert_eq!(entries[1].key, "docs/");
    assert_eq!(entries[1].size, 0);
    assert_eq!(entries[1].etag, "etag-folder");
    assert_eq!(entries[1].datamap, "{\"chunks\":[]}");

    assert_eq!(entries[2].key, "pending.bin");
    assert_eq!(entries[2].datamap, "");

    // 2. 404 unmaterialized bucket -> empty Vec
    let lazy = client.get_bucket_manifest("lazy-b").unwrap();
    assert!(lazy.is_empty());

    // 3. 503 SlowDown retries and succeeds
    let retried = client.get_bucket_manifest("retry-b").unwrap();
    assert!(retried.is_empty());

    // 4. 403 Forbidden -> Err
    let denied = client.get_bucket_manifest("other-b");
    assert!(denied.is_err());
    assert!(denied.unwrap_err().contains("status 403 Forbidden"));

    // 5. Malformed JSON -> Err
    let bad_json = client.get_bucket_manifest("bad-json-b");
    assert!(bad_json.is_err());
    assert!(bad_json
        .unwrap_err()
        .contains("Failed to parse bucket manifest JSON"));

    // 6. Unreachable port -> Err
    let bad_client = S3HttpClient::new(
        "http://127.0.0.1:1".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    assert!(bad_client.get_bucket_manifest("b1").is_err());
}

#[test]
fn test_s3_client_put_object_advanced_bytes_zero_copy_and_retry() {
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (503, vec![], b"SlowDown".to_vec()),
        (
            200,
            vec![
                ("etag", "\"etag-bytes-1\""),
                ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"c1\"]}"),
                ("x-amz-meta-batch-offset", "64"),
                ("x-amz-meta-file-length", "1068"),
            ],
            vec![],
        ),
        (200, vec![("etag", "\"etag-folder-bytes\"")], vec![]),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    let vec = vec![0x5Au8; 1068];
    let raw_ptr = vec.as_ptr();
    let payload_bytes = bytes::Bytes::from(vec);
    let cloned_bytes = payload_bytes.clone();
    assert_eq!(payload_bytes.as_ptr(), raw_ptr);
    assert_eq!(cloned_bytes.as_ptr(), raw_ptr);

    let res = client
        .put_object_advanced("b1", "/zero_copy/item.bin", payload_bytes, true)
        .expect("put_object_advanced should succeed after SlowDown retry");
    assert_eq!(res.key, "zero_copy/item.bin");
    assert_eq!(res.etag, "etag-bytes-1");
    assert_eq!(res.data_map, "autonomi://{\"chunks\":[\"c1\"]}");
    assert_eq!(res.batch_offset, 64);
    assert_eq!(res.file_length, 1068);
    assert_eq!(cloned_bytes.as_ptr(), raw_ptr);

    let folder_res = client
        .put_object_advanced("b1", "zero_copy/", bytes::Bytes::new(), false)
        .expect("put_object_advanced folder marker");
    assert_eq!(folder_res.key, "zero_copy/");
    assert_eq!(folder_res.etag, "etag-folder-bytes");
    assert_eq!(folder_res.data_map, "spooled");
    assert_eq!(folder_res.file_length, 0);
}

#[test]
fn test_s3_client_timeout_scaling_and_control_vs_data_plane_isolation() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let default_client = S3HttpClient::new(
        "http://127.0.0.1:8080".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    assert_eq!(
        default_client.control_plane_timeout,
        Duration::from_secs(30)
    );
    assert_eq!(
        default_client.data_transfer_timeout,
        Duration::from_secs(300)
    );

    // Fast-mode upload timeout: 300s base + (size / 512 KiB)s
    assert_eq!(
        default_client.upload_timeout_for(0, false),
        Duration::from_secs(300)
    );
    let hundred_mib: u64 = 100 * 1024 * 1024;
    assert_eq!(
        default_client.upload_timeout_for(hundred_mib, false),
        Duration::from_secs(300 + 200)
    );
    let one_gib: u64 = 1024 * 1024 * 1024;
    assert_eq!(
        default_client.upload_timeout_for(one_gib, false),
        Duration::from_secs(300 + 2048)
    );

    // Sync-mode upload timeout: 300s base + 120s commit window + (size / 512 KiB)s
    assert_eq!(
        default_client.upload_timeout_for(0, true),
        Duration::from_secs(420)
    );
    assert_eq!(
        default_client.upload_timeout_for(hundred_mib, true),
        Duration::from_secs(420 + 200)
    );

    // Download timeout: 300s base + (expected_size / 512 KiB)s
    assert_eq!(
        default_client.download_timeout_for(0),
        Duration::from_secs(300)
    );
    assert_eq!(
        default_client.download_timeout_for(hundred_mib),
        Duration::from_secs(300 + 200)
    );
    assert_eq!(
        default_client.download_timeout_for(one_gib),
        Duration::from_secs(300 + 2048)
    );

    // Live socket verification: a server that delays 160ms per response must
    // time out control-plane calls (60ms timeout) while succeeding on fast-mode
    // PUT, sync-mode PUT, and GET downloads (600ms data-transfer timeout).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = std::thread::spawn(move || {
        for _ in 0..7 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            std::thread::sleep(Duration::from_millis(160));
            if req.starts_with("PUT ") {
                let resp = "HTTP/1.1 200 OK\r\nETag: \"etag-slow-put\"\r\nx-amz-meta-datamap: autonomi://{\"chunks\":[\"slow\"]}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            } else if req.starts_with("GET /b1/large.bin ") {
                let body = b"slow-p2p-downloaded-payload";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(body);
            } else {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            }
            let _ = stream.flush();
        }
    });

    let client = S3HttpClient::new(format!("http://{addr}"), "ak".into(), "sk".into())
        .with_timeouts(Duration::from_millis(60), Duration::from_millis(600));
    assert_eq!(client.control_plane_timeout, Duration::from_millis(60));
    assert_eq!(client.data_transfer_timeout, Duration::from_millis(600));
    assert_eq!(
        client.upload_timeout_for(0, true),
        Duration::from_millis(900)
    );

    // 1. Fast-mode PUT (is_sync = false) succeeds despite exceeding control_plane_timeout (160ms > 60ms)
    let fast_put = client
        .put_object_advanced(
            "b1",
            "fast_large.bin",
            bytes::Bytes::from_static(b"payload"),
            false,
        )
        .expect("fast-mode PUT must use data_transfer_timeout, not control_plane_timeout");
    assert_eq!(fast_put.etag, "etag-slow-put");

    // 2. Sync-mode PUT (is_sync = true) succeeds
    let sync_put = client
        .put_object_advanced(
            "b1",
            "sync_large.bin",
            bytes::Bytes::from_static(b"payload"),
            true,
        )
        .expect("sync-mode PUT must succeed within scaled data_transfer_timeout");
    assert_eq!(sync_put.etag, "etag-slow-put");

    // 3. GET object download succeeds despite exceeding control_plane_timeout (160ms > 60ms)
    let downloaded = client
        .get_object_with_size_hint("b1", "large.bin", 27)
        .expect("GET object must use data_transfer_timeout, not control_plane_timeout");
    assert_eq!(downloaded, b"slow-p2p-downloaded-payload");

    // 4. Control-plane HEAD request times out at 60ms (4 attempts against 160ms delay)
    let head_err = client
        .head_object("b1", "large.bin")
        .expect_err("control-plane HEAD should enforce 60ms control_plane_timeout");
    assert!(head_err.contains("S3 HEAD failed"));

    let _ = server_handle.join();
}

#[test]
fn test_s3_client_get_object_retries_and_rejects_truncated_body() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let full_body = vec![0x42u8; 64];
    let full_body_clone = full_body.clone();

    let server_handle = std::thread::spawn(move || {
        for step in 0..6 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            if step == 1 {
                // Step 1 (second attempt of first get_object): full 64-byte body
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    full_body_clone.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&full_body_clone);
            } else {
                // Steps 0 and 2..=5: advertise Content-Length: 64, send only 16 bytes, close socket
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&full_body_clone[..16]);
            }
            let _ = stream.flush();
        }
    });

    let client = S3HttpClient::new(format!("http://{addr}"), "ak".into(), "sk".into());

    // First call: attempt 1 receives truncated 16/64 bytes, retries on attempt 2 and receives all 64 bytes
    let recovered = client
        .get_object("b1", " truncated_then_ok.bin ")
        .expect("get_object should retry truncated response body and succeed");
    assert_eq!(recovered, full_body);

    // Second call: all 4 attempts receive 16/64 bytes -> returns explicit error instead of corrupt partial bytes
    let err = client
        .get_object("b1", "always_truncated.bin")
        .expect_err("get_object must reject persistently truncated response body");
    assert!(
        err.contains("Incomplete response body") || err.contains("Failed to read response body"),
        "Unexpected error message: {err}"
    );

    let _ = server_handle.join();
}

#[test]
fn test_s3_client_cancel_flag_aborts_retry_loops_and_batch_delete() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_count = Arc::new(AtomicUsize::new(0));
    let req_count_server = req_count.clone();

    let endpoint = format!("http://{addr}");
    let mut client = S3HttpClient::new(endpoint.clone(), "ak".into(), "sk".into());
    let cancel_flag = client.cancel_flag.clone();

    let server_handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let c = req_count_server.fetch_add(1, Ordering::SeqCst) + 1;
        if c == 1 {
            // Flip cancel_flag while client enters 503 SlowDown backoff
            cancel_flag.store(true, Ordering::Relaxed);
        }
        let _ = stream.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 8\r\nConnection: close\r\n\r\nSlowDown",
        );
        let _ = stream.flush();
    });

    let err = client
        .put_object("b1", "cancel_test.bin", b"hello".to_vec(), false)
        .expect_err("put_object should abort immediately when cancel_flag is set");
    assert!(
        err.contains("Transfer cancelled"),
        "Expected Transfer cancelled error, got: {err}"
    );
    assert_eq!(
        req_count.load(Ordering::SeqCst),
        1,
        "Client must abort during first retry sleep without issuing remaining 5 retries"
    );

    // Pre-cancelled operations return Err("Transfer cancelled") without touching network
    assert_eq!(
        client.get_object("b1", "k").unwrap_err(),
        "Transfer cancelled"
    );
    assert_eq!(
        client.head_object("b1", "k").unwrap_err(),
        "Transfer cancelled"
    );
    assert_eq!(
        client.delete_object("b1", "k").unwrap_err(),
        "Transfer cancelled"
    );

    // cancel_and_reset installs a fresh uncancelled flag while keeping old clones cancelled
    let stale_clone = client.clone();
    client.cancel_and_reset();
    assert!(stale_clone.is_cancelled());
    assert!(!client.is_cancelled());

    let _ = server_handle.join();
}

#[test]
fn test_sign_request_has_no_backdoor_header_for_wrong_secret_key() {
    use chrono::TimeZone;
    let fixed_dt = Utc.with_ymd_and_hms(2026, 6, 15, 12, 0, 0).unwrap();
    let client_wrong = S3HttpClient::new(
        "http://127.0.0.1:9000".into(),
        "AKIA_MOCK_TEST".into(),
        "wrong-secret-key".into(),
    );
    let client_right = S3HttpClient::new(
        "http://127.0.0.1:9000".into(),
        "AKIA_MOCK_TEST".into(),
        "SECRET_MOCK_TEST_KEY".into(),
    );

    let headers_wrong = client_wrong.sign_request(
        "PUT",
        "/test-bucket/obj.bin",
        "",
        &[],
        b"payload",
        Some(fixed_dt),
    );
    let headers_right = client_right.sign_request(
        "PUT",
        "/test-bucket/obj.bin",
        "",
        &[],
        b"payload",
        Some(fixed_dt),
    );

    assert!(
        headers_wrong.get("x-s3nomi-bad-sig").is_none(),
        "sign_request must never emit backdoor x-s3nomi-bad-sig header"
    );
    let auth_wrong = headers_wrong
        .get(reqwest::header::AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap();
    let auth_right = headers_right
        .get(reqwest::header::AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        !auth_wrong.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-s3nomi-bad-sig")
    );
    assert_ne!(auth_wrong, auth_right);
}

#[test]
fn test_sign_request_strips_default_ports_and_cancel_aborts_transport_retries() {
    let fixed_dt = chrono::DateTime::parse_from_rfc3339("2026-03-29T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    let http_default = S3HttpClient::new(
        "http://s3.example.com:80".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    let http_implicit = S3HttpClient::new(
        "http://s3.example.com".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    let http_custom = S3HttpClient::new(
        "http://s3.example.com:8080".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    let h_http_def = http_default.sign_request("GET", "/b/k", "", &[], &[], Some(fixed_dt));
    let h_http_imp = http_implicit.sign_request("GET", "/b/k", "", &[], &[], Some(fixed_dt));
    let h_http_cus = http_custom.sign_request("GET", "/b/k", "", &[], &[], Some(fixed_dt));
    assert_eq!(
        h_http_def.get("authorization"),
        h_http_imp.get("authorization")
    );
    assert_ne!(
        h_http_def.get("authorization"),
        h_http_cus.get("authorization")
    );

    let https_default = S3HttpClient::new(
        "https://s3.example.com:443".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    let https_implicit = S3HttpClient::new(
        "https://s3.example.com".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    let h_https_def = https_default.sign_request("GET", "/b/k", "", &[], &[], Some(fixed_dt));
    let h_https_imp = https_implicit.sign_request("GET", "/b/k", "", &[], &[], Some(fixed_dt));
    assert_eq!(
        h_https_def.get("authorization"),
        h_https_imp.get("authorization")
    );

    // Cancelled client must abort all S3 operations immediately on transport error
    let dead_client = S3HttpClient::new(
        "http://127.0.0.1:1".to_string(),
        "ak".to_string(),
        "sk".to_string(),
    );
    cancel_endpoint_transfers("http://127.0.0.1:1");
    let put_err = dead_client
        .put_object_advanced("b", "k", bytes::Bytes::from_static(b"x"), false)
        .unwrap_err();
    assert_eq!(put_err, "Transfer cancelled");
    let del_err = dead_client.delete_object("b", "k").unwrap_err();
    assert_eq!(del_err, "Transfer cancelled");
    assert_eq!(
        dead_client.head_object("b", "k").unwrap_err(),
        "Transfer cancelled"
    );
    assert_eq!(
        dead_client.get_object("b", "k").unwrap_err(),
        "Transfer cancelled"
    );
    assert_eq!(
        dead_client.list_objects_page("b", None, 10).unwrap_err(),
        "Transfer cancelled"
    );
    assert_eq!(
        dead_client.list_buckets().unwrap_err(),
        "Transfer cancelled"
    );
    assert_eq!(
        dead_client.get_bucket_manifest("b").unwrap_err(),
        "Transfer cancelled"
    );
}

#[test]
fn test_xml_parsers_reject_truncation_wrong_roots_and_duplicate_continuation_tokens() {
    // 1. parse_list_objects_page_xml: empty, whitespace, wrong roots, trailing elements/text
    assert!(parse_list_objects_page_xml("", "b").is_err());
    assert!(parse_list_objects_page_xml("   \n\t  ", "b").is_err());
    assert!(parse_list_objects_page_xml("<?xml version=\"1.0\"?><!-- comment -->", "b").is_err());
    assert!(
        parse_list_objects_page_xml("<Error><Code>InternalError</Code></Error>", "b")
            .unwrap_err()
            .contains("expected <ListBucketResult>")
    );
    assert!(parse_list_objects_page_xml("<Error/>", "b")
        .unwrap_err()
        .contains("expected <ListBucketResult>"));
    assert!(
        parse_list_objects_page_xml("<html><body>502 Bad Gateway</body></html>", "b")
            .unwrap_err()
            .contains("expected <ListBucketResult>")
    );
    assert!(
        parse_list_objects_page_xml("stray text <ListBucketResult/>", "b")
            .unwrap_err()
            .contains("unexpected text outside <ListBucketResult>")
    );
    assert!(
        parse_list_objects_page_xml("<![CDATA[stray]]><ListBucketResult/>", "b")
            .unwrap_err()
            .contains("unexpected CDATA outside <ListBucketResult>")
    );
    assert!(parse_list_objects_page_xml("&amp;<ListBucketResult/>", "b")
        .unwrap_err()
        .contains("unexpected entity reference outside <ListBucketResult>"));
    assert!(
        parse_list_objects_page_xml("<ListBucketResult/><Extra/>", "b")
            .unwrap_err()
            .contains("unexpected element after closing")
    );
    assert!(parse_list_objects_page_xml(
        "<ListBucketResult></ListBucketResult><Extra></Extra>",
        "b"
    )
    .unwrap_err()
    .contains("unexpected element after closing"));

    // 2. Truncated mid-stream XML or mismatched tags
    assert!(parse_list_objects_page_xml(
        "<ListBucketResult><Contents><Key>a.bin</Key><Size>10</Size></Contents>",
        "b"
    )
    .unwrap_err()
    .contains("missing or unclosed <ListBucketResult>"));
    assert!(parse_list_objects_page_xml(
        "<ListBucketResult><Contents><Key>a.bin</Size></Contents></ListBucketResult>",
        "b"
    )
    .is_err());

    // 3. <IsTruncated>true</IsTruncated> without a non-empty <NextContinuationToken>
    assert!(
        parse_list_objects_page_xml(
            "<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>a.bin</Key><Size>1</Size></Contents></ListBucketResult>",
            "b"
        )
        .unwrap_err()
        .contains("missing <NextContinuationToken>")
    );
    assert!(
        parse_list_objects_page_xml(
            "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken/><Contents><Key>a.bin</Key><Size>1</Size></Contents></ListBucketResult>",
            "b"
        )
        .unwrap_err()
        .contains("missing <NextContinuationToken>")
    );
    assert!(
        parse_list_objects_page_xml(
            "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken></NextContinuationToken></ListBucketResult>",
            "b"
        )
        .unwrap_err()
        .contains("missing <NextContinuationToken>")
    );
    assert!(parse_list_objects_page_xml(
        "<ListBucketResult><IsTruncated>invalid-bool</IsTruncated></ListBucketResult>",
        "b"
    )
    .unwrap_err()
    .contains("invalid <IsTruncated> value"));

    // Self-closing <IsTruncated/> and <Key/>/<Size/>/<ETag/>/<LastModified/> inside <Contents>
    let self_closing_children = r#"<ListBucketResult>
        <IsTruncated/>
        <NextContinuationToken/>
        <Contents><Key/><Size/><ETag/><LastModified/><Extra/></Contents>
        <Contents><Key>valid.bin</Key><Size/><ETag/><LastModified/></Contents>
    </ListBucketResult>"#;
    let parsed_sc = parse_list_objects_page_xml(self_closing_children, "b").unwrap();
    assert_eq!(parsed_sc.objects.len(), 1);
    assert_eq!(parsed_sc.objects[0].key, "valid.bin");
    assert_eq!(parsed_sc.objects[0].size_bytes, 0);
    assert!(parsed_sc.next_continuation_token.is_none());

    // 4. parse_list_buckets_xml: empty, wrong root, truncated, <Bucket> outside <Buckets>
    assert!(parse_list_buckets_xml("").is_err());
    assert!(parse_list_buckets_xml("   ").is_err());
    assert!(
        parse_list_buckets_xml("<Error><Code>AccessDenied</Code></Error>")
            .unwrap_err()
            .contains("expected <ListAllMyBucketsResult>")
    );
    assert!(parse_list_buckets_xml("<Error/>")
        .unwrap_err()
        .contains("expected <ListAllMyBucketsResult>"));
    assert!(parse_list_buckets_xml("text <ListAllMyBucketsResult/>")
        .unwrap_err()
        .contains("unexpected text outside <ListAllMyBucketsResult>"));
    assert!(
        parse_list_buckets_xml("<![CDATA[x]]><ListAllMyBucketsResult/>")
            .unwrap_err()
            .contains("unexpected CDATA outside <ListAllMyBucketsResult>")
    );
    assert!(parse_list_buckets_xml("&amp;<ListAllMyBucketsResult/>")
        .unwrap_err()
        .contains("unexpected entity reference outside <ListAllMyBucketsResult>"));
    assert!(parse_list_buckets_xml("<ListAllMyBucketsResult/><Extra/>")
        .unwrap_err()
        .contains("unexpected element after closing"));
    assert!(
        parse_list_buckets_xml("<ListAllMyBucketsResult></ListAllMyBucketsResult><Extra/>")
            .unwrap_err()
            .contains("unexpected element after closing")
    );
    assert!(parse_list_buckets_xml(
        "<ListAllMyBucketsResult><Buckets><Bucket><Name>b1</Name></Bucket>"
    )
    .unwrap_err()
    .contains("missing or unclosed <ListAllMyBucketsResult>"));
    assert!(
        parse_list_buckets_xml("<ListAllMyBucketsResult><Buckets><Bucket><Name>b1</Bucket></Buckets></ListAllMyBucketsResult>")
            .is_err()
    );
    assert!(parse_list_buckets_xml("<ListAllMyBucketsResult/>")
        .unwrap()
        .is_empty());

    let buckets_ancestry_xml = r#"<ListAllMyBucketsResult>
        <Bucket><Name>direct_child_without_buckets_container</Name></Bucket>
        <Owner><Bucket><Name>inside_owner_not_buckets</Name></Bucket></Owner>
        <Buckets>
            <Bucket><Name/></Bucket>
            <Bucket><Name>real_bucket_1</Name></Bucket>
            <NotABucket><Name>ignored_bucket</Name></NotABucket>
        </Buckets>
    </ListAllMyBucketsResult>"#;
    assert_eq!(
        parse_list_buckets_xml(buckets_ancestry_xml).unwrap(),
        vec!["real_bucket_1".to_string()]
    );

    // 5. list_objects_paged must return Err on duplicate/cyclic NextContinuationToken
    let cyc_page1 = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>dup-tok</NextContinuationToken><Contents><Key>p1.bin</Key><Size>1</Size></Contents></ListBucketResult>".to_vec();
    let cyc_page2 = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>dup-tok</NextContinuationToken><Contents><Key>p2.bin</Key><Size>2</Size></Contents></ListBucketResult>".to_vec();
    let (ep, _tx) = spawn_mock_s3_server(vec![(200, vec![], cyc_page1), (200, vec![], cyc_page2)]);
    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
    let dup_err = client.list_objects("b1", "").unwrap_err();
    assert!(
        dup_err.contains("duplicate continuation token 'dup-tok'"),
        "Expected duplicate continuation token error, got: {dup_err}"
    );
}

#[test]
fn test_manifest_entry_deserializes_negative_i64_and_null_and_u64_fields() {
    let manifest_json = r#"[
        {
            "key": "spooled_sentinel.bin",
            "size": -1,
            "etag": "\"abc123\"",
            "datamap": "spooled",
            "batch_offset": -42,
            "file_length": -999,
            "created_at": "2026-11-14T12:00:00Z",
            "version_id": null,
            "is_latest": true
        },
        {
            "key": "normal_committed.bin",
            "size": 4096,
            "etag": "def456",
            "datamap": "autonomi://dm1",
            "batch_offset": 128,
            "file_length": 4096,
            "created_at": "2026-11-14T12:01:00Z",
            "is_latest": true
        },
        {
            "key": "null_and_string_numbers.bin",
            "size": null,
            "batch_offset": "-5",
            "file_length": "2048"
        }
    ]"#;

    let entries: Vec<ManifestEntry> = serde_json::from_str(manifest_json)
        .expect("ManifestEntry must deserialize signed negative i64, null, and string integers");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].key, "spooled_sentinel.bin");
    assert_eq!(entries[0].size, 0);
    assert_eq!(entries[0].batch_offset, 0);
    assert_eq!(entries[0].file_length, 0);

    assert_eq!(entries[1].key, "normal_committed.bin");
    assert_eq!(entries[1].size, 4096);
    assert_eq!(entries[1].batch_offset, 128);
    assert_eq!(entries[1].file_length, 4096);

    assert_eq!(entries[2].key, "null_and_string_numbers.bin");
    assert_eq!(entries[2].size, 0);
    assert_eq!(entries[2].batch_offset, 0);
    assert_eq!(entries[2].file_length, 2048);
}

#[test]
fn test_s3_client_wire_content_length_checked_against_raw_bytes_before_utf8_decoding() {
    use std::io::{Read, Write};
    // 20 bytes of non-UTF-8 0xFF expand to 60 bytes of U+FFFD under String::from_utf8_lossy.
    // If Content-Length declares 40 wire bytes, wire byte validation must still catch truncation
    // (20 < 40) and retry/fail rather than accepting lossy UTF-8 expansion (60 >= 40).
    let valid_manifest = br#"[{"key":"ok.bin","size":-1,"etag":"\"e1\"","datamap":"spooled","batch_offset":-1,"file_length":12}]"#;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for step in 0..6 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                if step == 1 {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        valid_manifest.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(valid_manifest);
                } else {
                    let mut resp =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\n"
                            .to_vec();
                    resp.extend_from_slice(&[0xFFu8; 20]);
                    let _ = stream.write_all(&resp);
                }
                let _ = stream.flush();
            }
        }
    });

    let client = S3HttpClient::new(
        format!("http://127.0.0.1:{}", port),
        "ak".to_string(),
        "sk".to_string(),
    );
    // First call: attempt 1 is truncated (20 of 40 wire bytes), retries on attempt 2 and succeeds
    let recovered = client
        .get_bucket_manifest("b1")
        .expect("get_bucket_manifest should retry truncated wire body and succeed on attempt 2");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].key, "ok.bin");
    assert_eq!(recovered[0].size, 0);
    assert_eq!(recovered[0].batch_offset, 0);
    assert_eq!(recovered[0].file_length, 12);

    // Second call: all 4 attempts are truncated -> must fail
    let err = client.get_bucket_manifest("b1").unwrap_err();
    assert!(
        err.contains("Incomplete response body")
            || err.contains("Failed to read manifest response"),
        "Expected wire byte truncation error, got: {err}"
    );
}

#[test]
fn test_parse_raw_response_headers_preserves_multi_value_and_obs_text_headers() {
    let raw = "x-amz-meta-tag: alpha\r\nx-amz-meta-tag: beta\r\nx-custom-obs: value-\u{00e9}\r\ncontent-length: 128\r\n";
    let headers = parse_raw_response_headers(raw);

    let tags: Vec<&[u8]> = headers
        .get_all("x-amz-meta-tag")
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    assert_eq!(tags, vec![b"alpha".as_slice(), b"beta".as_slice()]);
    assert!(headers.get("x-custom-obs").is_some());
    assert_eq!(
        headers.get("content-length").and_then(|v| v.to_str().ok()),
        Some("128")
    );
}

#[test]
fn test_sigv4_host_header_lowercasing_matches_normalized_url() {
    let client_mixed = S3HttpClient::new(
        "https://S3.Example.COM:443".to_string(),
        "AKIA_HOST_CASE".to_string(),
        "SECRET_HOST_CASE".to_string(),
    );
    let client_lower = S3HttpClient::new(
        "https://s3.example.com".to_string(),
        "AKIA_HOST_CASE".to_string(),
        "SECRET_HOST_CASE".to_string(),
    );
    let fixed_now = DateTime::parse_from_rfc3339("2026-11-14T18:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let headers_mixed =
        client_mixed.sign_request("GET", "/bucket-1", "list-type=2", &[], b"", Some(fixed_now));
    let headers_lower =
        client_lower.sign_request("GET", "/bucket-1", "list-type=2", &[], b"", Some(fixed_now));
    assert_eq!(
        headers_mixed.get(reqwest::header::AUTHORIZATION),
        headers_lower.get(reqwest::header::AUTHORIZATION),
        "SigV4 canonical host header must be lowercased so mixed-case endpoint hostnames match normalized Host header"
    );
}

#[test]
fn test_manifest_and_list_objects_page_404_disambiguation_and_reserved_bucket_rejection() {
    let (ep, _stop) = spawn_mock_s3_server(vec![
        // 1. get_bucket_manifest: s3nomi unmaterialized bucket 404 -> Ok(vec![])
        (
            404,
            vec![],
            b"Bucket 'lazy-bucket' not found for tenant 'tenant-a'".to_vec(),
        ),
        // 2. get_bucket_manifest: generic proxy/route 404 -> Err so caller falls back to HEAD
        (404, vec![], b"404 page not found".to_vec()),
        // 3. list_objects_page: first page NoSuchBucket 404 -> Ok(empty page)
        (
            404,
            vec![],
            b"<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>".to_vec(),
        ),
        // 4. list_objects_page: mid-pagination 404 (with continuation token) -> Err (must not truncate catalog)
        (
            404,
            vec![],
            b"<Error><Code>NoSuchBucket</Code><Message>Bucket vanished mid-sync</Message></Error>".to_vec(),
        ),
        // 5. list_objects_page: first page generic 404 without NoSuchBucket -> Err
        (404, vec![], b"404 Gateway Route Not Found".to_vec()),
    ]);

    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

    // 1. Unmaterialized tenant bucket 404 returns empty manifest
    let lazy_manifest = client
        .get_bucket_manifest("lazy-bucket")
        .expect("s3nomi 'not found for tenant' 404 should return empty manifest");
    assert!(lazy_manifest.is_empty());

    // 2. Generic 404 on manifest endpoint returns Err
    let generic_manifest_err = client
        .get_bucket_manifest("lazy-bucket")
        .expect_err("Generic 404 on manifest endpoint must return Err to trigger HEAD fallback");
    assert!(generic_manifest_err.contains("404"));

    // 3. First page NoSuchBucket 404 returns empty page
    let empty_page = client
        .list_objects_page("lazy-bucket", None, 100)
        .expect("First-page NoSuchBucket 404 should return empty page");
    assert!(empty_page.objects.is_empty());

    // 4. Mid-pagination 404 (continuation_token = Some("tok-2")) must return Err
    let mid_sync_err = client
        .list_objects_page("lazy-bucket", Some("tok-2"), 100)
        .expect_err("Mid-pagination 404 must return Err rather than silently truncating listing");
    assert!(mid_sync_err.contains("404"));

    // 5. Generic 404 on first page without NoSuchBucket must return Err
    let generic_list_err = client
        .list_objects_page("lazy-bucket", None, 100)
        .expect_err("Generic non-NoSuchBucket 404 on ListObjectsV2 must return Err");
    assert!(generic_list_err.contains("404"));

    // 6. Reserved and invalid bucket names must be rejected before sending any HTTP request
    for bad_bucket in ["__batch__", "_s3nomi", "..", "bad/bucket"] {
        assert!(client.get_bucket_manifest(bad_bucket).is_err());
        assert!(client
            .put_object(bad_bucket, "k", b"v".as_slice(), false)
            .is_err());
        assert!(client.head_object(bad_bucket, "k").is_err());
        assert!(client.get_object(bad_bucket, "k").is_err());
        assert!(client.delete_object(bad_bucket, "k").is_err());
        assert!(client.list_objects_page(bad_bucket, None, 10).is_err());
    }
}

#[test]
fn test_multipart_xml_parsers_content_range_and_http_range_if_match() {
    // 1. InitiateMultipartUploadResult XML parser
    let init_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
    <InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
        <Bucket>vault-b</Bucket>
        <Key>big.bin</Key>
        <UploadId>upload-id-xyz-987</UploadId>
    </InitiateMultipartUploadResult>"#;
    assert_eq!(
        parse_initiate_multipart_upload_xml(init_xml).unwrap(),
        "upload-id-xyz-987"
    );
    assert!(parse_initiate_multipart_upload_xml("<InitiateMultipartUploadResult/>").is_err());
    assert!(
        parse_initiate_multipart_upload_xml("<WrongRoot><UploadId>x</UploadId></WrongRoot>")
            .is_err()
    );

    // 2. CompleteMultipartUpload XML formatter & parser (including HTTP 200 <Error> rejection)
    let req_xml = format_complete_multipart_upload_xml(&[
        (1, "etag-part-1".to_string()),
        (2, "\"etag-part-2\"".to_string()),
    ]);
    assert!(req_xml.contains("<Part><PartNumber>1</PartNumber><ETag>\"etag-part-1\"</ETag></Part>"));
    assert!(req_xml.contains("<Part><PartNumber>2</PartNumber><ETag>\"etag-part-2\"</ETag></Part>"));

    let comp_ok = r#"<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><ETag>"final-mpu-etag"</ETag></CompleteMultipartUploadResult>"#;
    assert_eq!(
        parse_complete_multipart_upload_xml(comp_ok).unwrap(),
        "final-mpu-etag"
    );
    let comp_200_err =
        r#"<Error><Code>InternalError</Code><Message>Part assembly failed</Message></Error>"#;
    let err_msg = parse_complete_multipart_upload_xml(comp_200_err).unwrap_err();
    assert!(err_msg.contains("InternalError"), "got: {err_msg}");

    // 3. Content-Range total size parser
    assert_eq!(
        parse_content_range_total("bytes 0-8388655/25165904"),
        Some(25_165_904)
    );
    assert_eq!(parse_content_range_total("bytes 0-47/*"), None);
    assert_eq!(parse_content_range_total("invalid"), None);

    // 4. S3HttpClient::get_object_range (206 Partial Content, 412 If-Match mismatch, 200 OK fallback)
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        for step in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            match step {
                0 => {
                    assert!(req.contains("range: bytes=0-3\r\n"), "req: {req}");
                    let resp = "HTTP/1.1 206 Partial Content\r\nETag: \"v1-etag\"\r\nContent-Range: bytes 0-3/10\r\nContent-Length: 4\r\nConnection: close\r\n\r\nABCD";
                    let _ = stream.write_all(resp.as_bytes());
                }
                1 => {
                    assert!(req.contains("if-match: \"v1-etag\"\r\n"), "req: {req}");
                    let resp = "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
                _ => {
                    let resp = "HTTP/1.1 200 OK\r\nETag: \"v2-etag\"\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789";
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
            let _ = stream.flush();
        }
    });

    let client = S3HttpClient::new(format!("http://127.0.0.1:{port}"), "ak".into(), "sk".into());
    let r0 = client
        .get_object_range("b1", "obj.bin", 0, 3, None)
        .unwrap();
    assert_eq!(r0.bytes, b"ABCD");
    assert_eq!(r0.total_object_size, 10);
    assert_eq!(r0.etag, "v1-etag");

    let r412 = client
        .get_object_range("b1", "obj.bin", 4, 9, Some("v1-etag"))
        .unwrap_err();
    assert!(
        r412.contains("412") || r412.contains("modified"),
        "got: {r412}"
    );

    let r200 = client
        .get_object_range("b1", "obj.bin", 2, 5, None)
        .unwrap();
    assert_eq!(r200.bytes, b"2345");
    assert_eq!(r200.total_object_size, 10);
    assert_eq!(r200.etag, "v2-etag");
    srv.join().unwrap();
}

#[test]
fn test_wasm_cors_expose_headers_diagnostics_and_cross_origin_detection() {
    use reqwest::header::{HeaderMap, HeaderValue};

    // 1. Missing Content-Range on 206 Partial Content fails explicitly when CORS-sensitive (wasm32)
    let empty_headers = HeaderMap::new();
    let missing_cr_err =
        resolve_206_total_object_size(&empty_headers, 0, 8_388_656, true).unwrap_err();
    assert!(
        missing_cr_err.contains("without an exposed Content-Range header")
            && missing_cr_err.contains("Access-Control-Expose-Headers")
            && missing_cr_err.contains("x-s3nomi-tenant-id"),
        "unexpected error: {missing_cr_err}"
    );
    // Non-wasm fallback preserves start + received_len for minimal synthetic sockets
    assert_eq!(
        resolve_206_total_object_size(&empty_headers, 100, 50, false).unwrap(),
        150
    );

    // 2. Wildcard '*' Content-Range total on 206 fails explicitly on wasm32
    let mut star_headers = HeaderMap::new();
    star_headers.insert("content-range", HeaderValue::from_static("bytes 0-47/*"));
    let star_err = resolve_206_total_object_size(&star_headers, 0, 48, true).unwrap_err();
    assert!(
        star_err.contains("invalid or unknown-total Content-Range"),
        "unexpected error: {star_err}"
    );

    // 3. Exposed valid Content-Range succeeds on both wasm32 and native
    let mut valid_headers = HeaderMap::new();
    valid_headers.insert(
        "content-range",
        HeaderValue::from_static("bytes 0-8388655/25165904"),
    );
    assert_eq!(
        resolve_206_total_object_size(&valid_headers, 0, 8_388_656, true).unwrap(),
        25_165_904
    );

    // 4. UploadPart missing ETag surfaces explicit Access-Control-Expose-Headers diagnostic
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf);
        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    });
    let client = S3HttpClient::new(format!("http://127.0.0.1:{port}"), "ak".into(), "sk".into());
    let etag_err = client
        .upload_part(
            "b1",
            "large.bin",
            "upload-1",
            1,
            bytes::Bytes::from_static(b"part"),
        )
        .unwrap_err();
    assert!(
        etag_err.contains("S3 UploadPart succeeded without an ETag header")
            && etag_err.contains("Access-Control-Expose-Headers"),
        "unexpected UploadPart error: {etag_err}"
    );
    srv.join().unwrap();

    // 5. Cross-origin detection for wasm_http status-0 diagnostics
    assert!(!is_cross_origin_request_url(
        "https://vault.example.com/bucket/key",
        Some("https://vault.example.com")
    ));
    assert!(!is_cross_origin_request_url(
        "http://127.0.0.1:8080/bucket/key",
        Some("http://127.0.0.1:8080")
    ));
    assert!(is_cross_origin_request_url(
        "http://127.0.0.1:9120/bucket/key",
        Some("http://127.0.0.1:8080")
    ));
    assert!(is_cross_origin_request_url(
        "https://s3nomi-gateway.example.com/bucket/key",
        Some("https://app.example.com")
    ));
    assert!(!is_cross_origin_request_url(
        "https://s3nomi-gateway.example.com/bucket/key",
        None
    ));

    // 6. wasm32 Range header construction keeps `range` and `if-match` unsigned so browser
    //    `206 Partial Content` sparse-cache clamping (`bytes=0-8388655` -> `bytes=0-71`) never
    //    corrupts SigV4 `SignedHeaders` (`29.29`), while native still signs both headers.
    let wasm_hdrs = client.build_range_request_headers(
        "/b1/alpha.txt",
        "bytes=0-8388655",
        Some("\"etag-alpha\""),
        false,
    );
    let wasm_auth = wasm_hdrs.get("authorization").unwrap().to_str().unwrap();
    assert!(
        wasm_auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date,"),
        "wasm32 SignedHeaders must exclude transport range/if-match: {wasm_auth}"
    );
    assert_eq!(wasm_hdrs.get("range").unwrap(), "bytes=0-8388655");
    assert_eq!(wasm_hdrs.get("if-match").unwrap(), "\"etag-alpha\"");

    let native_hdrs = client.build_range_request_headers(
        "/b1/alpha.txt",
        "bytes=0-8388655",
        Some("\"etag-alpha\""),
        true,
    );
    let native_auth = native_hdrs.get("authorization").unwrap().to_str().unwrap();
    assert!(
        native_auth.contains("SignedHeaders=host;if-match;range;x-amz-content-sha256;x-amz-date,"),
        "native SignedHeaders must sign if-match and range: {native_auth}"
    );
}

#[test]
fn test_s3_client_blocks_cleartext_remote_http_and_forbids_3xx_redirects_29_48() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    // 1. Defense-in-depth: direct S3HttpClient network calls reject remote cleartext HTTP & SSRF
    for bad_ep in ["http://192.0.2.99:9120", "http://169.254.169.254"] {
        let cli = S3HttpClient::new(bad_ep.into(), "ak".into(), "sk".into());
        assert!(cli.list_buckets_with_quota().is_err());
        assert!(cli.fetch_metrics(Some("secret-bearer")).is_err());
        assert!(cli
            .put_object_advanced("b", "k", bytes::Bytes::from_static(b"x"), false)
            .is_err());
        assert!(cli.get_object("b", "k").is_err());
        assert!(cli.abort_multipart_upload("b", "k", "uid-1").is_err());
    }

    // 2. Native reqwest client disables automatic 3xx redirect following (`Policy::none()`)
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let _ = target_listener.set_nonblocking(true);
    let target_hits = Arc::new(AtomicUsize::new(0));

    let redir_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redir_port = redir_listener.local_addr().unwrap().port();
    let target_loc = format!("http://127.0.0.1:{target_port}/redirected-target");
    let redir_handle = std::thread::spawn(move || {
        // Serve 2 redirect responses: one for ListBuckets (307 -> target_loc) and one for /metrics (302 -> SSRF IP)
        for loc in [
            target_loc.as_str(),
            "http://169.254.169.254/latest/meta-data/",
        ] {
            if let Ok((mut stream, _)) = redir_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
    });

    let redir_cli = S3HttpClient::new(
        format!("http://127.0.0.1:{redir_port}"),
        "ak".into(),
        "sk".into(),
    );
    let lb_err = redir_cli
        .list_buckets_with_quota()
        .expect_err("307 redirect on ListBuckets must not be followed");
    assert!(
        lb_err.contains("307"),
        "expected unfollowed 307 status error, got: {lb_err}"
    );
    let (metrics_status, _) = redir_cli
        .fetch_metrics(Some("secret-metrics-token"))
        .expect("fetch_metrics returns raw 307 status without following SSRF redirect");
    assert_eq!(metrics_status, 307);

    redir_handle.join().unwrap();
    if target_listener.accept().is_ok() {
        target_hits.fetch_add(1, Ordering::SeqCst);
    }
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "S3HttpClient must never follow 3xx Location redirects"
    );

    // 3. wasm32 XHR `responseURL` validation rejects cross-origin, HTTPS-downgrade, and SSRF redirects
    assert!(validate_xhr_response_url("https://vault.example.com/b/k", None).is_ok());
    assert!(validate_xhr_response_url("https://vault.example.com/b/k", Some("")).is_ok());
    assert!(validate_xhr_response_url(
        "https://vault.example.com/b/k",
        Some("https://vault.example.com/b/k")
    )
    .is_ok());
    assert!(validate_xhr_response_url(
        "http://127.0.0.1:8080/b/k",
        Some("http://127.0.0.1:8080/b/k")
    )
    .is_ok());
    // HTTPS -> HTTP downgrade on same hostname must fail
    assert!(validate_xhr_response_url(
        "https://vault.example.com/b/k",
        Some("http://vault.example.com/b/k")
    )
    .unwrap_err()
    .contains("different origin"));
    // Cross-host redirect must fail
    assert!(validate_xhr_response_url(
        "https://vault.example.com/b/k",
        Some("https://evil.example.com/b/k")
    )
    .unwrap_err()
    .contains("different origin"));
    // SSRF target must fail
    assert!(validate_xhr_response_url(
        "http://127.0.0.1:8080/b/k",
        Some("http://169.254.169.254/latest/meta-data/")
    )
    .is_err());
    // Malformed responseURL must fail
    assert!(
        validate_xhr_response_url("https://vault.example.com/b/k", Some("not a valid url"))
            .is_err()
    );
}

#[test]
fn test_parse_s3_error_xml_structured_codes_and_root_depth_guards() {
    use crate::errors::S3nomiErrorCode;
    use crate::s3_client::xml::{classify_s3_xml_error_code, parse_s3_error_xml};

    // 1. Standard S3 `<Error><Code>` responses across domain classifications
    let no_such_key = parse_s3_error_xml(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>NoSuchKey</Code>
  <Message>The specified key does not exist.</Message>
  <Key>docs/report.pdf</Key>
  <RequestId>req-123</RequestId>
</Error>"#,
    )
    .expect("valid S3 Error XML");
    assert_eq!(no_such_key.code, "NoSuchKey");
    assert_eq!(no_such_key.message, "The specified key does not exist.");
    assert_eq!(
        classify_s3_xml_error_code(404, &no_such_key.code),
        S3nomiErrorCode::NotFound
    );

    // 2. CDATA & XML entity unescaping + nested `<Details><Code>` non-clobbering guard
    let nested = parse_s3_error_xml(
        r#"<Error>
  <Code><![CDATA[SlowDown]]></Code>
  <Details><Code>NestedIgnoredCode</Code><Message>NestedIgnoredMsg</Message></Details>
  <Message>Please reduce your request rate &amp; retry.</Message>
</Error>"#,
    )
    .expect("CDATA Error XML");
    assert_eq!(nested.code, "SlowDown");
    assert_eq!(nested.message, "Please reduce your request rate & retry.");
    assert_eq!(
        classify_s3_xml_error_code(503, &nested.code),
        S3nomiErrorCode::RateLimited
    );

    // 3. Exhaustive S3 error code mapping checks
    assert_eq!(
        classify_s3_xml_error_code(404, "NoSuchBucket"),
        S3nomiErrorCode::NotFound
    );
    assert_eq!(
        classify_s3_xml_error_code(403, "InvalidAccessKeyId"),
        S3nomiErrorCode::AuthFailed
    );
    assert_eq!(
        classify_s3_xml_error_code(403, "SignatureDoesNotMatch"),
        S3nomiErrorCode::AuthFailed
    );
    assert_eq!(
        classify_s3_xml_error_code(403, "AccessDenied"),
        S3nomiErrorCode::AuthFailed
    );
    assert_eq!(
        classify_s3_xml_error_code(400, "InvalidBucketName"),
        S3nomiErrorCode::InvalidBucketName
    );
    assert_eq!(
        classify_s3_xml_error_code(400, "EntityTooLarge"),
        S3nomiErrorCode::ObjectTooLargeForBuffer
    );
    assert_eq!(
        classify_s3_xml_error_code(409, "BucketAlreadyExists"),
        S3nomiErrorCode::AlreadyExists
    );
    assert_eq!(
        classify_s3_xml_error_code(408, "RequestTimeout"),
        S3nomiErrorCode::StreamInterrupted
    );
    assert_eq!(
        classify_s3_xml_error_code(400, "RequestTimeout"),
        S3nomiErrorCode::StreamInterrupted
    );
    assert_eq!(
        classify_s3_xml_error_code(408, ""),
        S3nomiErrorCode::StreamInterrupted
    );

    // 4. UTF-8 BOM (`\u{feff}`) + XML namespace-prefixed `<s3:Error>` & `<CompleteMultipartUploadResult>`
    let bom_ns_err = parse_s3_error_xml(
        "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <s3:Error xmlns:s3=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
           <s3:Code> NoSuchKey </s3:Code>\
           <s3:Message>Key missing with BOM &amp; prefix</s3:Message>\
         </s3:Error>",
    )
    .expect("BOM + namespace-prefixed S3 Error XML must parse");
    assert_eq!(bom_ns_err.code, "NoSuchKey");
    assert_eq!(bom_ns_err.message, "Key missing with BOM & prefix");

    let bom_mpu_etag = crate::s3_client::xml::parse_complete_multipart_upload_xml(
        "\u{feff}<s3:CompleteMultipartUploadResult xmlns:s3=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
           <s3:ETag>\"etag-bom-123\"</s3:ETag>\
         </s3:CompleteMultipartUploadResult>",
    )
    .expect("BOM + namespace CompleteMultipartUploadResult must parse");
    assert_eq!(bom_mpu_etag, "etag-bom-123");

    let bom_mpu_err = crate::s3_client::xml::parse_complete_multipart_upload_xml(
        "\u{feff}<s3:Error xmlns:s3=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
           <s3:Code>SlowDown</s3:Code>\
           <s3:Message>Reduce your request rate</s3:Message>\
         </s3:Error>",
    )
    .expect_err("HTTP 200 in-body Error XML with BOM must fail");
    assert_eq!(bom_mpu_err.code, S3nomiErrorCode::RateLimited);

    // 5. Negative cases: non-Error XML, empty Code, malformed XML must return None
    assert!(parse_s3_error_xml("<ListBucketResult><Name>b1</Name></ListBucketResult>").is_none());
    assert!(parse_s3_error_xml("<Error><Message>missing code</Message></Error>").is_none());
    assert!(parse_s3_error_xml("Gateway timeout upstream HTML 404").is_none());
    assert!(parse_s3_error_xml("<Error><Code>NoSuchKey").is_none());
}

#[test]
fn test_request_timeout_does_not_trigger_slow_down_retry_on_fast_mode_upload() {
    use crate::errors::S3nomiErrorCode;

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf);
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let body = br#"<Error><Code>RequestTimeout</Code><Message>Your socket connection to the server was not read from or written to within the timeout period.</Message></Error>"#;
            let hdr = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
        }
    });

    let client = S3HttpClient::new(
        format!("http://127.0.0.1:{port}"),
        "ak".to_string(),
        "sk".to_string(),
    );
    let err = client
        .put_object_advanced(
            "b1",
            "fast.bin",
            bytes::Bytes::from_static(b"payload"),
            false,
        )
        .expect_err("400 RequestTimeout on fast-mode upload must fail immediately");
    srv.join().unwrap();
    assert_eq!(err.code, S3nomiErrorCode::StreamInterrupted);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "400 RequestTimeout must NOT be misclassified as RateLimited/SlowDown"
    );
}

#[test]
fn test_v3_stream_truncation_retries_as_stream_interrupted_while_tampering_fails_fast() {
    use crate::crypto_v3::{decrypt_v3_reader_to_writer, StreamEncryptorV3};
    use crate::errors::S3nomiErrorCode;
    use std::io::{Cursor, Read, Seek, SeekFrom, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let master_key = [0x42u8; 32];
    let plaintext = b"Zero-knowledge v3 streaming truncation vs AEAD tamper test data!";
    let mut enc = StreamEncryptorV3::new(master_key, 23).expect("encryptor init");
    let cipher = enc
        .encrypt_chunk(plaintext, true)
        .expect("encrypt v3 chunk");
    let full_wire_len = cipher.len() as u64;
    assert_eq!(full_wire_len, (32 + plaintext.len() + 16) as u64);

    // 1. Direct clean-EOF truncation (< 32B header) with declared expected_wire_len -> StreamInterrupted
    let mut sink = Vec::new();
    let hdr_trunc_err = decrypt_v3_reader_to_writer(
        Cursor::new(&cipher[..16]),
        &mut sink,
        master_key,
        Some(full_wire_len),
        None,
    )
    .expect_err("truncated header must fail");
    assert_eq!(hdr_trunc_err.code, S3nomiErrorCode::StreamInterrupted);

    // Without expected_wire_len (genuinely tiny unencrypted/invalid object), < 32B -> Internal
    let short_plain_err = decrypt_v3_reader_to_writer(
        Cursor::new(&cipher[..16]),
        &mut sink,
        master_key,
        None,
        None,
    )
    .expect_err("short non-v3 payload must fail");
    assert_eq!(short_plain_err.code, S3nomiErrorCode::Internal);

    // 2. Direct clean-EOF mid-chunk truncation (48B < full_wire_len) -> StreamInterrupted (NOT AeadDecryptionFailed)
    sink.clear();
    let mid_trunc_err = decrypt_v3_reader_to_writer(
        Cursor::new(&cipher[..48]),
        &mut sink,
        master_key,
        Some(full_wire_len),
        None,
    )
    .expect_err("truncated mid-frame stream must fail");
    assert_eq!(mid_trunc_err.code, S3nomiErrorCode::StreamInterrupted);

    // 3. Full-length tampered ciphertext -> AeadDecryptionFailed
    let mut tampered = cipher.clone();
    tampered[40] ^= 0xFF;
    sink.clear();
    let tamper_err = decrypt_v3_reader_to_writer(
        Cursor::new(&tampered[..]),
        &mut sink,
        master_key,
        Some(full_wire_len),
        None,
    )
    .expect_err("tampered ciphertext must fail Poly1305");
    assert_eq!(tamper_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    // 4. End-to-end HTTP `stream_v3_object_to_file`: retries truncated HTTP 200 streams (16B & 48B)
    //    and succeeds on the 3rd attempt with exact decrypted plaintext.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let cipher_srv = cipher.clone();
    let srv = std::thread::spawn(move || {
        for attempt in 0..3usize {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf);
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let slice: &[u8] = match attempt {
                0 => &cipher_srv[..16],
                1 => &cipher_srv[..48],
                _ => &cipher_srv[..],
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                cipher_srv.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(slice);
            let _ = stream.flush();
        }
    });

    let client = S3HttpClient::new(
        format!("http://127.0.0.1:{port}"),
        "ak".to_string(),
        "sk".to_string(),
    );
    let tmp_path = std::env::temp_dir().join(format!(
        "s3nomi_trunc_retry_test_{}_{}.part",
        std::process::id(),
        port
    ));
    let mut part_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&tmp_path)
        .unwrap();
    let written = client
        .stream_v3_object_to_file("b1", "doc.bin", full_wire_len, master_key, &mut part_file)
        .expect("truncated HTTP 200 streams must retry and recover on 3rd attempt");
    srv.join().unwrap();
    assert_eq!(written, plaintext.len() as u64);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    part_file.seek(SeekFrom::Start(0)).unwrap();
    let mut recovered = Vec::new();
    part_file.read_to_end(&mut recovered).unwrap();
    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(recovered, plaintext);

    // 5. End-to-end HTTP `stream_v3_object_to_file` on tampered full-length payload fails fast (1 attempt)
    let tamper_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tamper_port = tamper_listener.local_addr().unwrap().port();
    let tamper_hits = Arc::new(AtomicUsize::new(0));
    let tamper_hits_srv = Arc::clone(&tamper_hits);
    let tamper_srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = tamper_listener.accept() {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf);
            tamper_hits_srv.fetch_add(1, Ordering::SeqCst);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                tampered.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&tampered);
            let _ = stream.flush();
        }
    });
    let tamper_client = S3HttpClient::new(
        format!("http://127.0.0.1:{tamper_port}"),
        "ak".to_string(),
        "sk".to_string(),
    );
    let mut tamper_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&tmp_path)
        .unwrap();
    let http_tamper_err = tamper_client
        .stream_v3_object_to_file("b1", "doc.bin", full_wire_len, master_key, &mut tamper_file)
        .expect_err("tampered HTTP 200 payload must fail AEAD immediately");
    let _ = std::fs::remove_file(&tmp_path);
    tamper_srv.join().unwrap();
    assert_eq!(http_tamper_err.code, S3nomiErrorCode::AeadDecryptionFailed);
    assert_eq!(
        tamper_hits.load(Ordering::SeqCst),
        1,
        "AEAD authentication failure must NOT retry"
    );
}

#[test]
fn test_s3_http_error_classification_eliminates_404_substring_false_positives() {
    use crate::errors::S3nomiErrorCode;

    // 1. Port `:14040` connection refused error contains substring "404" (`14040`),
    //    and MUST NOT be misclassified as `S3nomiErrorCode::NotFound`!
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let free_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    // Test direct connection failure on an unreachable loopback port + explicit `:14040` URL if free:
    let probe_ep = match std::net::TcpListener::bind("127.0.0.1:14040") {
        Ok(l) => {
            drop(l);
            "http://127.0.0.1:14040".to_string()
        }
        Err(_) => format!("http://127.0.0.1:{free_port}"),
    };
    let mut dead_client = S3HttpClient::new(probe_ep.clone(), "ak".to_string(), "sk".to_string());
    dead_client.control_plane_timeout = Duration::from_millis(80);
    let conn_err = dead_client
        .head_object("b1", "obj-404-name.bin")
        .unwrap_err();
    assert_ne!(
        conn_err.code,
        S3nomiErrorCode::NotFound,
        "Connection error containing '404' in port/key ({conn_err}) must never classify as NotFound"
    );
    assert_eq!(conn_err.code, S3nomiErrorCode::StreamInterrupted);

    // 2. HTTP 500 error whose message body contains "404" (e.g., "received 404 of 1024 bytes")
    //    must classify as `Internal`, NEVER `NotFound`!
    let mock_500 = (
        500,
        vec![("Content-Type", "application/xml")],
        br#"<Error><Code>InternalError</Code><Message>Upstream stream truncated: received 404 of 1024 bytes</Message></Error>"#.to_vec(),
    );
    let (ep_500, _tx_500) = spawn_mock_s3_server(vec![
        mock_500.clone(),
        mock_500.clone(),
        mock_500.clone(),
        mock_500,
    ]);
    let client_500 = S3HttpClient::new(ep_500, "ak".to_string(), "sk".to_string());
    let err_500 = client_500
        .get_object_range("b1", "k1", 0, 1023, None)
        .unwrap_err();
    assert!(err_500.contains("404"));
    assert_eq!(err_500.code, S3nomiErrorCode::Internal);
    assert_ne!(err_500.code, S3nomiErrorCode::NotFound);

    // 3. Genuine HTTP 404 `<Error><Code>NoSuchKey</Code>` classifies as `NotFound`.
    let (ep_404, _tx_404) = spawn_mock_s3_server(vec![(
        404,
        vec![("Content-Type", "application/xml")],
        br#"<Error><Code>NoSuchKey</Code><Message>Key missing</Message></Error>"#.to_vec(),
    )]);
    let client_404 = S3HttpClient::new(ep_404, "ak".to_string(), "sk".to_string());
    let err_404 = client_404.head_object("b1", "missing.bin").unwrap_err();
    assert_eq!(err_404.code, S3nomiErrorCode::NotFound);
}

#[test]
fn test_30_10_work_queue_commit_headers_bounded_range_and_xml_walker_invariants() {
    use crate::errors::{S3nomiError, S3nomiErrorCode};
    use crate::s3_client::types::parse_s3nomi_commit_headers;
    use reqwest::header::{HeaderMap, HeaderValue};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    // 1. `run_cancellable_work_queue`: empty, parallel completion, cancellation, error short-circuit,
    //    and panic `AbortOnDrop` sibling termination.
    let cancel = AtomicBool::new(false);
    run_cancellable_work_queue::<u32, _>(&[], 4, &cancel, |_| {
        panic!("empty slice must not invoke worker_fn")
    })
    .expect("empty slice succeeds");

    let items: Vec<usize> = (0..64).collect();
    let seen = Mutex::new(Vec::new());
    run_cancellable_work_queue(&items, 8, &cancel, |&v| {
        seen.lock().unwrap().push(v);
        Ok(())
    })
    .expect("all 64 items processed");
    let mut out = seen.into_inner().unwrap();
    out.sort_unstable();
    assert_eq!(out, items);

    let pre_cancelled = AtomicBool::new(true);
    let cancel_err = run_cancellable_work_queue(&items, 4, &pre_cancelled, |_| Ok(()))
        .expect_err("pre-cancelled queue must return Cancelled");
    assert_eq!(cancel_err.code, S3nomiErrorCode::Cancelled);

    // Post-final-item cancellation race guard: if `cancel_flag` flips to `true` while the final
    // item is completing and 100% of items succeed, Native must return `Ok(())` (matching wasm32).
    let post_final_cancel = AtomicBool::new(false);
    run_cancellable_work_queue(&[0usize], 1, &post_final_cancel, |_| {
        post_final_cancel.store(true, Ordering::Release);
        Ok(())
    })
    .expect("post-final-item cancel_flag flip after 100% completion must return Ok(())");

    let multi_final_cancel = AtomicBool::new(false);
    let completed_count = AtomicUsize::new(0);
    run_cancellable_work_queue(&[10usize, 20, 30, 40], 4, &multi_final_cancel, |_| {
        if completed_count.fetch_add(1, Ordering::SeqCst) == 3 {
            multi_final_cancel.store(true, Ordering::Release);
        }
        Ok(())
    })
    .expect("multi-worker post-final-item cancel_flag flip must return Ok(())");
    assert_eq!(completed_count.load(Ordering::SeqCst), 4);

    let calls_before_err = AtomicUsize::new(0);
    let fail_err = run_cancellable_work_queue(&items, 2, &cancel, |&v| {
        calls_before_err.fetch_add(1, Ordering::SeqCst);
        if v == 3 {
            return Err(S3nomiError::rate_limited("simulated 503"));
        }
        std::thread::sleep(Duration::from_millis(5));
        Ok(())
    })
    .expect_err("worker error must abort queue");
    assert_eq!(fail_err.code, S3nomiErrorCode::RateLimited);
    assert!(calls_before_err.load(Ordering::SeqCst) < items.len());

    let panic_calls = AtomicUsize::new(0);
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = run_cancellable_work_queue(&items, 2, &cancel, |&v| {
            panic_calls.fetch_add(1, Ordering::SeqCst);
            if v == 1 {
                panic!("simulated worker panic");
            }
            std::thread::sleep(Duration::from_millis(10));
            Ok(())
        });
    }));
    assert!(panic_res.is_err(), "worker panic must unwind cleanly");
    assert!(
        panic_calls.load(Ordering::SeqCst) < items.len(),
        "AbortOnDrop guard must stop sibling workers on panic"
    );

    // 2. `parse_s3nomi_commit_headers` + `try_downgrade_sync_commit_timeout` parity across PUT/MPU/HEAD
    let mut hdrs = HeaderMap::new();
    hdrs.insert("etag", HeaderValue::from_static("  \"hdr-etag-99\" "));
    hdrs.insert(
        "x-amz-meta-datamap",
        HeaderValue::from_static("autonomi://{\"c\":1}"),
    );
    hdrs.insert("x-amz-meta-batch-offset", HeaderValue::from_static(" 512 "));
    hdrs.insert("x-amz-meta-file-length", HeaderValue::from_static(" 4096 "));
    let parsed = parse_s3nomi_commit_headers(&hdrs);
    let put_res = parsed
        .clone()
        .into_put_result("doc.bin", true, 100, Some("xml-etag-1".into()));
    assert_eq!(put_res.etag, "xml-etag-1");
    assert_eq!(put_res.data_map, "autonomi://{\"c\":1}");
    assert_eq!(put_res.batch_offset, 512);
    assert_eq!(put_res.file_length, 4096);

    let head_res = parsed.into_head_result("doc.bin");
    assert_eq!(head_res.etag, "hdr-etag-99");
    assert_eq!(head_res.batch_offset, 512);
    assert_eq!(head_res.file_length, 4096);

    let downgraded = S3HttpClient::try_downgrade_sync_commit_timeout(
        true,
        408,
        &hdrs,
        "<Error><Code>RequestTimeout</Code><Message>Upload spooled but timed out</Message></Error>",
        "doc.bin",
        8192,
    )
    .expect("sync 408 RequestTimeout must downgrade to spooled");
    assert_eq!(downgraded.data_map, SPOOLED_DATAMAP);
    assert_eq!(downgraded.etag, "hdr-etag-99");
    assert_eq!(downgraded.batch_offset, 0);
    assert_eq!(downgraded.file_length, 8192);
    assert!(S3HttpClient::try_downgrade_sync_commit_timeout(
        false,
        408,
        &hdrs,
        "<Error><Code>RequestTimeout</Code></Error>",
        "doc.bin",
        8192,
    )
    .is_none());

    // 3. `get_object_range` oversized 206 (> max_slice) and oversized 200 (> MAX_OBJECT_BYTES) fail fast
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let hits_srv = std::sync::Arc::clone(&hits);
    let srv = std::thread::spawn(move || {
        for step in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req);
            hits_srv.fetch_add(1, Ordering::SeqCst);
            if step == 0 {
                // Requested 4 bytes (0..=3), server sends 6 bytes on 206 without Content-Length
                let resp = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-5/10\r\nConnection: close\r\n\r\nABCDEF";
                let _ = stream.write_all(resp.as_bytes());
            } else {
                // Server ignores Range and declares Content-Length > MAX_OBJECT_BYTES on 200 OK
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_OBJECT_BYTES + 1
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            let _ = stream.flush();
        }
    });
    let client = S3HttpClient::new(format!("http://127.0.0.1:{port}"), "ak".into(), "sk".into());
    let over_206 = client.get_object_range("b1", "k1", 0, 3, None).unwrap_err();
    assert_eq!(over_206.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
    let over_200 = client.get_object_range("b1", "k1", 0, 3, None).unwrap_err();
    assert_eq!(over_200.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
    srv.join().unwrap();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "ObjectTooLargeForBuffer must fail permanently without retry"
    );

    // 4. XML walker edge cases: empty `<Code/>` followed by valid `<Code>`, second `<Code>` ignored,
    //    and `<Error/>` on HTTP 200 CompleteMultipartUpload rejected as in-body error.
    let multi_code_err = crate::s3_client::xml::parse_s3_error_xml(
        "<Error><Code/><Code>SlowDown</Code><Code>IgnoredLater</Code><Message>busy</Message></Error>",
    )
    .expect("second non-empty Code after empty Code must parse");
    assert_eq!(multi_code_err.code, "SlowDown");
    assert_eq!(multi_code_err.message, "busy");

    let empty_err_root = parse_complete_multipart_upload_xml("<Error/>")
        .expect_err("<Error/> on HTTP 200 CompleteMultipartUpload must fail");
    assert!(empty_err_root.contains("in-body error"));

    // 5. Control-plane & `/metrics` `MAX_CONTROL_PLANE_BODY_BYTES` fail-fast + `/metrics` truncation rejection
    let cp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cp_port = cp_listener.local_addr().unwrap().port();
    let cp_hits = std::sync::Arc::new(AtomicUsize::new(0));
    let cp_hits_srv = std::sync::Arc::clone(&cp_hits);
    let cp_srv = std::thread::spawn(move || {
        for step in 0..3 {
            let (mut stream, _) = cp_listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req);
            cp_hits_srv.fetch_add(1, Ordering::SeqCst);
            match step {
                0 | 1 => {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        MAX_CONTROL_PLANE_BODY_BYTES + 1
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                _ => {
                    // Truncated `/metrics` wire stream: declares 128 bytes, closes after 24 bytes
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 128\r\nConnection: close\r\n\r\ns3nomi_spool_used_bytes ";
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
            let _ = stream.flush();
        }
    });
    let cp_client = S3HttpClient::new(
        format!("http://127.0.0.1:{cp_port}"),
        "ak".into(),
        "sk".into(),
    );
    let over_lb = cp_client.list_buckets_with_quota().unwrap_err();
    assert_eq!(over_lb.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
    let over_metrics = cp_client.fetch_metrics(None).unwrap_err();
    assert_eq!(over_metrics.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
    let trunc_metrics = cp_client.fetch_metrics(None).unwrap_err();
    assert_eq!(trunc_metrics.code, S3nomiErrorCode::StreamInterrupted);
    cp_srv.join().unwrap();
    assert_eq!(
        cp_hits.load(Ordering::SeqCst),
        3,
        "MAX_CONTROL_PLANE_BODY_BYTES overflow and single-shot /metrics truncation must not retry"
    );
}
