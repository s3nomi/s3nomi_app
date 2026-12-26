use super::*;

#[test]
fn test_aws_sigv4_signing_determinism() {
    let client = S3HttpClient::new(
        "http://127.0.0.1:8080".to_string(),
        "AKIA_TEST_KEY".to_string(),
        "SECRET_TEST_KEY".to_string(),
    );

    assert!(client.is_configured());

    let fixed_time = UtcDateTime::parse_rfc3339("2026-10-11T00:00:00Z").unwrap();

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
        "AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/20261011/eu-north-1/s3/aws4_request"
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
            UtcDateTime::UNIX_EPOCH.timestamp_millis()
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
fn test_s3_client_list_objects_paged_capped_halts_at_record_ceiling() {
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

    // Cap of 1 record: only the first page is fetched, `Ok(true)` reports the cap hit,
    // and the second page is never requested (`32.5`).
    let (ep, _tx) = spawn_mock_s3_server(vec![
        (200, vec![], page("p1.txt", Some("t1"))),
        (200, vec![], page("p2.txt", None)),
    ]);
    let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());
    let mut seen: Vec<String> = Vec::new();
    let capped = client
        .list_objects_paged_capped("b1", "", Some(1), |p| {
            seen.extend(p.into_iter().map(|r| r.key));
            Ok(())
        })
        .unwrap();
    assert!(
        capped,
        "cap hit must be reported as a structured diagnostic"
    );
    assert_eq!(seen, vec!["p1.txt".to_string()]);

    // No cap (`None`) behaves exactly like `list_objects_paged` and reports `Ok(false)`.
    let (ep2, _tx2) = spawn_mock_s3_server(vec![
        (200, vec![], page("p1.txt", Some("t1"))),
        (200, vec![], page("p2.txt", None)),
    ]);
    let client2 = S3HttpClient::new(ep2, "ak".to_string(), "sk".to_string());
    let mut seen2: Vec<String> = Vec::new();
    let capped2 = client2
        .list_objects_paged_capped("b1", "", None, |p| {
            seen2.extend(p.into_iter().map(|r| r.key));
            Ok(())
        })
        .unwrap();
    assert!(!capped2);
    assert_eq!(seen2, vec!["p1.txt".to_string(), "p2.txt".to_string()]);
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
) -> (String, crate::test_support::mock_s3::TestS3Server) {
    let srv = crate::test_support::mock_s3::TestS3Server::from_queued_tuples(responses);
    (srv.endpoint(), srv)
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
    let srv = crate::test_support::mock_s3::TestS3Server::start_permissive();

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    let file_res = client.put_object("b1", "empty.txt", vec![], false).unwrap();
    assert_eq!(file_res.data_map, "spooled");

    let folder_res = client.put_object("b1", "subdir/", vec![], false).unwrap();
    assert_eq!(folder_res.data_map, "spooled");

    let reqs = srv.recorded_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[0].header("x-amz-meta-x-amz-key"),
        Some("chacha20-poly1305")
    );
    assert_eq!(
        reqs[1].header("x-amz-meta-x-amz-key"),
        Some("folder-marker")
    );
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
    let now = Some(UtcDateTime::now());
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
    let fixed_dt = UtcDateTime::parse_rfc3339("2026-01-01T00:00:00Z").unwrap();
    let headers = client.sign_request("GET", "/bucket/key", "", &[], b"", Some(fixed_dt));
    let clean_headers =
        clean_client.sign_request("GET", "/bucket/key", "", &[], b"", Some(fixed_dt));
    assert_eq!(
        headers.get(http::header::AUTHORIZATION).unwrap(),
        clean_headers.get(http::header::AUTHORIZATION).unwrap()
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
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    let srv = TestS3Server::from_responses([
        MockHttpResponse::status(200).with_xml(
            "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>t2</NextContinuationToken><Contents><Key>k1.bin</Key><Size>8</Size></Contents></ListBucketResult>",
        ),
        MockHttpResponse::status(404).with_xml("<Error><Code>NoSuchBucket</Code></Error>"),
        MockHttpResponse::status(403).with_xml("<Error><Code>AccessDenied</Code></Error>"),
        MockHttpResponse::status(200)
            .with_text("s3nomi_spool_used_bytes 1024\ns3nomi_spool_max_bytes 4096\n"),
        MockHttpResponse::status(401).with_text("# Unauthorized\n"),
    ]);

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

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

    let reqs = srv.recorded_requests();
    assert_eq!(reqs.len(), 5);
    assert!(reqs[0]
        .request_line()
        .starts_with("GET /b1?continuation-token=t1&list-type=2&max-keys=1 HTTP"));
    assert!(reqs[1]
        .request_line()
        .starts_with("GET /lazy-b?list-type=2&max-keys=1 HTTP"));
    assert_eq!(
        reqs[3].header("authorization"),
        Some("Bearer secret-metrics-tok")
    );
    assert!(reqs[4].header("authorization").is_none());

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
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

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
    let srv = TestS3Server::with_hook(|req, _| {
        let resp = if req.method == "PUT" {
            MockHttpResponse::status(200)
                .with_header("ETag", "\"etag-slow-put\"")
                .with_header("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"slow\"]}")
        } else if req.method == "GET" && req.path == "/b1/large.bin" {
            MockHttpResponse::status(200).with_body(b"slow-p2p-downloaded-payload".to_vec())
        } else {
            MockHttpResponse::status(200)
        };
        HookAction::Respond(resp.with_delay(Duration::from_millis(160)))
    });

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into())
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
}

#[test]
fn test_s3_client_get_object_retries_and_rejects_truncated_body() {
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    let full_body = vec![0x42u8; 64];
    let trunc = || {
        MockHttpResponse::status(200)
            .with_declared_content_length(64)
            .with_body(full_body[..16].to_vec())
    };
    let srv = TestS3Server::from_responses([
        trunc(),
        MockHttpResponse::status(200).with_body(full_body.clone()),
        trunc(),
        trunc(),
        trunc(),
        trunc(),
    ]);

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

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
}

#[test]
fn test_s3_client_cancel_flag_aborts_retry_loops_and_batch_delete() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let cancel_slot: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
    let cancel_slot_srv = Arc::clone(&cancel_slot);
    let srv = TestS3Server::with_hook(move |_, _| {
        if let Some(flag) = cancel_slot_srv.lock().unwrap().as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
        HookAction::Respond(MockHttpResponse::status(503).with_text("SlowDown"))
    });

    let mut client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    *cancel_slot.lock().unwrap() = Some(client.cancel_flag.clone());

    let err = client
        .put_object("b1", "cancel_test.bin", b"hello".to_vec(), false)
        .expect_err("put_object should abort immediately when cancel_flag is set");
    assert!(
        err.contains("Transfer cancelled"),
        "Expected Transfer cancelled error, got: {err}"
    );
    assert_eq!(
        srv.request_count(),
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
}

#[test]
fn test_sign_request_has_no_backdoor_header_for_wrong_secret_key() {
    let fixed_dt = UtcDateTime::from_ymd_hms(2026, 6, 15, 12, 0, 0).unwrap();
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
        .get(http::header::AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap();
    let auth_right = headers_right
        .get(http::header::AUTHORIZATION)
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
    let fixed_dt = UtcDateTime::parse_rfc3339("2026-03-29T12:00:00Z").unwrap();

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
            "etag": "etag-null",
            "datamap": "",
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
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    // 20 bytes of non-UTF-8 0xFF expand to 60 bytes of U+FFFD under String::from_utf8_lossy.
    // If Content-Length declares 40 wire bytes, wire byte validation must still catch truncation
    // (20 < 40) and retry/fail rather than accepting lossy UTF-8 expansion (60 >= 40).
    let valid_manifest = br#"[{"key":"ok.bin","size":-1,"etag":"\"e1\"","datamap":"spooled","batch_offset":-1,"file_length":12}]"#;
    let trunc = || {
        MockHttpResponse::status(200)
            .with_declared_content_length(40)
            .with_body(vec![0xFFu8; 20])
    };
    let srv = TestS3Server::from_responses([
        trunc(),
        MockHttpResponse::status(200).with_body(valid_manifest.to_vec()),
        trunc(),
        trunc(),
        trunc(),
        trunc(),
    ]);

    let client = S3HttpClient::new(srv.endpoint(), "ak".to_string(), "sk".to_string());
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
    let fixed_now = UtcDateTime::parse_rfc3339("2026-11-14T18:00:00Z").unwrap();
    let headers_mixed =
        client_mixed.sign_request("GET", "/bucket-1", "list-type=2", &[], b"", Some(fixed_now));
    let headers_lower =
        client_lower.sign_request("GET", "/bucket-1", "list-type=2", &[], b"", Some(fixed_now));
    assert_eq!(
        headers_mixed.get(http::header::AUTHORIZATION),
        headers_lower.get(http::header::AUTHORIZATION),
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
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};
    let step = std::sync::atomic::AtomicUsize::new(0);
    let srv = TestS3Server::with_hook(move |req, _| {
        match step.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => {
                assert_eq!(req.header("range"), Some("bytes=0-3"), "req: {req:?}");
                HookAction::Respond(
                    MockHttpResponse::status(206)
                        .with_header("ETag", "\"v1-etag\"")
                        .with_header("Content-Range", "bytes 0-3/10")
                        .with_body(b"ABCD".to_vec()),
                )
            }
            1 => {
                assert_eq!(req.header("if-match"), Some("\"v1-etag\""), "req: {req:?}");
                HookAction::Respond(MockHttpResponse::status(412))
            }
            _ => HookAction::Respond(
                MockHttpResponse::status(200)
                    .with_header("ETag", "\"v2-etag\"")
                    .with_body(b"0123456789".to_vec()),
            ),
        }
    });

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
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
}

#[test]
fn test_get_object_range_200_ok_fallback_multichunk_fallible_slice() {
    // `32.1`: a server that ignores `Range` and answers `200 OK` with a body spanning many
    // 64 KiB bounded read windows must still produce a byte-exact, exactly-sized slice via the
    // fallible `try_reserve_exact` + `extend_from_slice` path (no infallible `.to_vec()`).
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    const BODY_LEN: usize = 200 * 1024 + 7; // spans 4 x 64 KiB read windows
    let body: Vec<u8> = (0..BODY_LEN).map(|i| (i as u32 % 251) as u8).collect();
    let srv = TestS3Server::from_responses([
        MockHttpResponse::status(200)
            .with_header("ETag", "\"multi-etag\"")
            .with_body(body.clone()),
        MockHttpResponse::status(200)
            .with_header("ETag", "\"multi-etag\"")
            .with_body(body.clone()),
    ]);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let (start, end_incl) = (65_000usize, 131_071usize);
    let res = client
        .get_object_range("b1", "multi.bin", start as u64, end_incl as u64, None)
        .unwrap();
    assert_eq!(res.bytes, body[start..=end_incl]);
    assert_eq!(res.bytes.len(), end_incl - start + 1);
    assert!(res.bytes.capacity() >= res.bytes.len());
    assert_eq!(res.total_object_size, BODY_LEN as u64);
    assert_eq!(res.etag, "multi-etag");

    // Zero-length slice at the very end of the body must also succeed cleanly.
    let tail = client
        .get_object_range(
            "b1",
            "multi.bin",
            (BODY_LEN - 1) as u64,
            (BODY_LEN + 99) as u64,
            None,
        )
        .unwrap();
    assert_eq!(tail.bytes, vec![body[BODY_LEN - 1]]);
}

#[test]
fn test_wasm_cors_expose_headers_diagnostics_and_cross_origin_detection() {
    use http::header::{HeaderMap, HeaderValue};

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
    let srv = crate::test_support::mock_s3::TestS3Server::from_responses([
        crate::test_support::mock_s3::MockHttpResponse::status(200),
    ]);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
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

    // 6. Both wasm32 and native Range requests sign `range` and optional `if-match` inside
    //    SigV4 `SignedHeaders` (`37.1`), and wasm32 XHR never injects `pragma: no-cache` or
    //    un-signed cache-busting query params.
    let range_if_match_hdrs = client.build_range_request_headers(
        "/b1/alpha.txt",
        "bytes=0-8388655",
        Some("\"etag-alpha\""),
    );
    let auth_with_if_match = range_if_match_hdrs
        .get(http::header::AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        auth_with_if_match
            .contains("SignedHeaders=host;if-match;range;x-amz-content-sha256;x-amz-date,"),
        "SignedHeaders must sign if-match and range on both wasm32 and native: {auth_with_if_match}"
    );
    assert_eq!(range_if_match_hdrs.get("range").unwrap(), "bytes=0-8388655");
    assert_eq!(
        range_if_match_hdrs.get("if-match").unwrap(),
        "\"etag-alpha\""
    );

    let range_only_hdrs = client.build_range_request_headers("/b1/alpha.txt", "bytes=64-127", None);
    let auth_range_only = range_only_hdrs
        .get(http::header::AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        auth_range_only.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"),
        "SignedHeaders must sign range when if-match is absent: {auth_range_only}"
    );
    assert_eq!(range_only_hdrs.get("range").unwrap(), "bytes=64-127");
    assert!(range_only_hdrs.get("if-match").is_none());

    let xhr_get_headers =
        crate::s3_client::types::collect_wasm_xhr_request_headers("GET", &range_if_match_hdrs);
    assert!(
        !xhr_get_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("pragma")),
        "wasm32 XHR must never inject non-CORS-safelisted pragma header: {xhr_get_headers:?}"
    );
    assert!(
        xhr_get_headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("cache-control") && v == "no-cache, no-store, max-age=0"
        }),
        "wasm32 GET must include unsigned cache-control revalidation header: {xhr_get_headers:?}"
    );
    assert!(
        xhr_get_headers
            .iter()
            .any(|(k, v)| k == "range" && v == "bytes=0-8388655")
            && xhr_get_headers
                .iter()
                .any(|(k, v)| k == "if-match" && v == "\"etag-alpha\""),
        "wasm32 XHR must preserve signed range and if-match headers: {xhr_get_headers:?}"
    );
    let xhr_put_headers =
        crate::s3_client::types::collect_wasm_xhr_request_headers("PUT", &range_if_match_hdrs);
    assert!(
        !xhr_put_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("pragma")
                || k.eq_ignore_ascii_case("cache-control")),
        "wasm32 PUT must not inject GET cache headers: {xhr_put_headers:?}"
    );
}

#[test]
fn test_s3_client_blocks_cleartext_remote_http_and_forbids_3xx_redirects() {
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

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
    let target_srv = TestS3Server::start();
    let target_loc = format!("{}/redirected-target", target_srv.endpoint());
    let redir_srv = TestS3Server::from_responses([
        MockHttpResponse::status(307).with_header("Location", target_loc),
        MockHttpResponse::status(307)
            .with_header("Location", "http://169.254.169.254/latest/meta-data/"),
    ]);

    let redir_cli = S3HttpClient::new(redir_srv.endpoint(), "ak".into(), "sk".into());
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

    assert_eq!(
        target_srv.raw_accepted_connections(),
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

    // `32.10`: `RequestTimeTooSkewed` is clock drift, NOT invalid credentials — must NOT
    // fall through the `401 | 403 => AuthFailed` status fallback.
    assert_eq!(
        classify_s3_xml_error_code(403, "RequestTimeTooSkewed"),
        S3nomiErrorCode::ClockSkewed
    );
    assert_eq!(
        classify_s3_xml_error_code(400, " RequestTimeTooSkewed "),
        S3nomiErrorCode::ClockSkewed
    );
    assert_ne!(
        classify_s3_xml_error_code(403, "RequestTimeTooSkewed"),
        S3nomiErrorCode::AuthFailed
    );
    let skewed_xml = parse_s3_error_xml(
        "<Error><Code>RequestTimeTooSkewed</Code>\
         <Message>The difference between the request time and the current time is too large.</Message>\
         </Error>",
    )
    .expect("RequestTimeTooSkewed Error XML");
    assert_eq!(
        classify_s3_xml_error_code(403, &skewed_xml.code),
        S3nomiErrorCode::ClockSkewed
    );
    let skewed_err =
        S3HttpClient::classify_s3_http_error("ListObjectsV2", http::StatusCode::FORBIDDEN,
            "<Error><Code>RequestTimeTooSkewed</Code><Message>The difference between the request time and the current time is too large.</Message></Error>");
    assert_eq!(skewed_err.code, S3nomiErrorCode::ClockSkewed);
    // Non-XML 403 body mentioning the token still classifies as clock skew (`32.10`).
    let skewed_plain = S3HttpClient::classify_s3_http_error(
        "PutObject",
        http::StatusCode::FORBIDDEN,
        "RequestTimeTooSkewed: clock skew exceeds 15 minutes",
    );
    assert_eq!(skewed_plain.code, S3nomiErrorCode::ClockSkewed);
    // Plain 403 without the token stays AuthFailed.
    let auth_plain = S3HttpClient::classify_s3_http_error(
        "PutObject",
        http::StatusCode::FORBIDDEN,
        "SignatureDoesNotMatch",
    );
    assert_eq!(auth_plain.code, S3nomiErrorCode::AuthFailed);
    assert_eq!(S3nomiErrorCode::ClockSkewed.as_wire_tag(), "clockSkewed");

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

    // 5. Negative cases: non-Error XML, empty Code, control-only Code, malformed XML must return None
    assert!(parse_s3_error_xml("<ListBucketResult><Name>b1</Name></ListBucketResult>").is_none());
    assert!(parse_s3_error_xml("<Error><Message>missing code</Message></Error>").is_none());
    assert!(parse_s3_error_xml(
        "<Error><Code>\x1b[31m\u{202e}\u{200b}</Code><Message>x</Message></Error>"
    )
    .is_none());
    assert!(parse_s3_error_xml("Gateway timeout upstream HTML 404").is_none());
    assert!(parse_s3_error_xml("<Error><Code>NoSuchKey").is_none());
}

#[test]
fn test_s3_error_xml_and_http_responses_sanitize_ansi_bidi_and_bound_multi_kib_bodies() {
    use crate::errors::{S3nomiErrorCode, MAX_S3NOMI_ERROR_MESSAGE_BYTES};
    use crate::s3_client::xml::{
        classify_s3_xml_error_code, parse_complete_multipart_upload_xml, parse_s3_error_xml,
    };
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    // 1. Poisoned S3 XML <Code>/<Message> with OSC-52, CSI, C1 CSI, DCS/PM/APC, \r overwrite,
    //    BEL/BS, bidi RLO/RLI, and zero-width chars.
    let poisoned_xml = "<Error>\
           <Code>\x1b[31mSlow\u{200b}Down\u{202e}</Code>\
           <Message>Throttle\x1b]52;c;c2VjcmV0\x07 \x1b]0;st\x1b\\\x1b[2J\u{009b}31m\
             \x1bPdcs\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\rFAKE_LINE\x07\x08 \
             invoice_\u{202e}fdp.exe\u{2067}</Message>\
         </Error>";
    let parsed = parse_s3_error_xml(poisoned_xml).expect("sanitized Error XML must parse");
    assert_eq!(parsed.code, "SlowDown");
    assert_eq!(
        classify_s3_xml_error_code(503, &parsed.code),
        S3nomiErrorCode::RateLimited
    );
    assert!(!parsed.message.contains('\x1b'));
    assert!(!parsed.message.contains('\u{009b}'));
    assert!(!parsed.message.contains('\u{202e}'));
    assert!(!parsed.message.contains('\u{2067}'));
    assert!(!parsed.message.contains('\r'));
    assert!(!parsed.message.contains('\x07'));
    assert!(!parsed.message.contains('\x08'));
    assert!(parsed.message.contains("FAKE_LINE"));
    assert!(parsed.message.contains("invoice_fdp.exe"));

    // 2. Multi-KiB (> 16 KiB) multi-byte UTF-8 XML & CompleteMultipartUpload error bodies
    //    are bounded cleanly to <= 512 UTF-8 bytes without char-boundary panics.
    let huge_code = "NoSuchKey".to_string() + &"🔒".repeat(5_000);
    let huge_msg = "Prefix ".to_string() + &"🔒".repeat(5_000);
    let huge_xml = format!("<Error><Code>{huge_code}</Code><Message>{huge_msg}</Message></Error>");
    assert!(huge_xml.len() > 16 * 1024);

    let parsed_huge = parse_s3_error_xml(&huge_xml).expect("oversized Error XML must parse");
    assert!(parsed_huge.code.len() <= MAX_S3NOMI_ERROR_MESSAGE_BYTES);
    assert!(parsed_huge.message.len() <= MAX_S3NOMI_ERROR_MESSAGE_BYTES);
    assert!(parsed_huge.code.ends_with("..."));
    assert!(parsed_huge.message.ends_with("..."));

    // 2b. Invisible `\u{200b}` / `\u{e0041}` / `\x1b[31m` padding > 4 KiB BEFORE real text in
    //     `<Code>` / `<Message>` is stripped during streaming so the real error survives intact.
    let padded_xml = format!(
        "<Error><Code>{}\x1b[31mAccessDenied</Code><Message>{}\x1b[31mReal upstream mismatch</Message></Error>",
        "\u{200b}".repeat(1500),
        "\u{200b}".repeat(1500) + &"\u{e0041}".repeat(500)
    );
    assert!(padded_xml.len() > 8 * 1024);
    let parsed_padded =
        parse_s3_error_xml(&padded_xml).expect("padded Error XML must retain real text");
    assert_eq!(parsed_padded.code, "AccessDenied");
    assert_eq!(parsed_padded.message, "Real upstream mismatch");

    let mpu_err = parse_complete_multipart_upload_xml(&huge_xml)
        .expect_err("oversized in-body Error XML must fail cleanly");
    assert!(mpu_err.message.len() <= MAX_S3NOMI_ERROR_MESSAGE_BYTES);

    // 3. End-to-end Mock HTTP 403 with > 16 KiB ANSI/bidi/UTF-8 error body is sanitized and bounded.
    let huge_html_ansi = format!(
        "<html><body>\x1b]52;c;c2VjcmV0\x07\x1b[2J\u{009b}31m\u{202e}Denied\rOVERWRITE {}</body></html>",
        "🦀".repeat(5_000)
    );
    assert!(huge_html_ansi.len() > 16 * 1024);
    let srv = TestS3Server::from_responses([
        MockHttpResponse::status(403).with_body(huge_html_ansi.into_bytes())
    ]);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    let http_err = client
        .list_objects("b1", "")
        .expect_err("403 must fail with sanitized bounded error");
    assert_eq!(http_err.code, S3nomiErrorCode::AuthFailed);
    assert!(http_err.message.len() <= MAX_S3NOMI_ERROR_MESSAGE_BYTES);
    assert!(!http_err.message.contains('\x1b'));
    assert!(!http_err.message.contains('\u{009b}'));
    assert!(!http_err.message.contains('\u{202e}'));
    assert!(!http_err.message.contains('\r'));

    // 4. Remote ListObjectsV2 keys with Unicode bidi remain addressable/deletable by exact `s3_key`
    //    while local download basename derivation strips the RLO spoofing codepoint end-to-end
    //    when streaming into `downloads_dir`.
    let rlo_key = "docs/invoice_\u{202e}fdp.exe";
    let list_xml = format!(
        "<ListBucketResult><Contents><Key>{rlo_key}</Key><Size>42</Size></Contents></ListBucketResult>"
    );
    let recs = parse_list_objects_xml(&list_xml, "b1").unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].key, rlo_key);
    assert_eq!(
        crate::s3_utils::sanitize_download_filename(&recs[0].key),
        "invoice_fdp.exe"
    );

    #[cfg(not(target_arch = "wasm32"))]
    {
        use crate::crypto_v3::seal_v3_slice;
        use crate::transfer_engine::context::PreparedDownloadTarget;
        use crate::transfer_engine::single_transfer::stream_download_to_downloads_dir;

        let test_key = [0x42u8; 32];
        let plaintext = b"Confidential invoice bytes";
        let sealed = seal_v3_slice(plaintext, test_key).unwrap();
        let mut hdr = [0u8; crate::crypto_v3::ENVELOPE_HEADER_LEN];
        hdr.copy_from_slice(&sealed[..crate::crypto_v3::ENVELOPE_HEADER_LEN]);
        let bind_hex =
            crate::crypto_v3::derive_object_path_bind_tag_hex(&test_key, "b1", &recs[0].key, &hdr);
        let dl_srv = TestS3Server::from_responses([MockHttpResponse::status(200)
            .with_declared_content_length(sealed.len() as u64)
            .with_header("x-amz-meta-s3n-bind", &bind_hex)
            .with_body(sealed.to_vec())]);
        let dl_client = S3HttpClient::new(dl_srv.endpoint(), "ak".into(), "sk".into());
        let dl_dir = std::env::temp_dir().join(format!("s3nomi_36_2_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dl_dir);
        std::fs::create_dir_all(&dl_dir).unwrap();

        let target = PreparedDownloadTarget {
            http_client: dl_client,
            target_bucket: "b1".to_string(),
            clean_key: recs[0].key.clone(),
            expected_size: sealed.len() as u64,
        };
        let committed = stream_download_to_downloads_dir(
            &target,
            "tenant-1",
            test_key,
            &dl_dir.to_string_lossy(),
        )
        .expect("RLO-keyed remote object must download and commit safely");
        assert!(
            committed.ends_with("invoice_fdp.exe"),
            "committed path must sanitize RLO basename: {committed}"
        );
        assert!(!committed.contains('\u{202e}'));
        assert_eq!(std::fs::read(&committed).unwrap(), plaintext);

        let wire_reqs = dl_srv.recorded_requests();
        assert_eq!(wire_reqs.len(), 1);
        assert_eq!(wire_reqs[0].path, "/b1/docs/invoice_%E2%80%AEfdp.exe");

        let _ = std::fs::remove_dir_all(&dl_dir);
    }
}

#[test]
fn test_request_timeout_does_not_trigger_slow_down_retry_on_fast_mode_upload() {
    use crate::errors::S3nomiErrorCode;
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    let srv = TestS3Server::from_responses((0..4).map(|_| {
        MockHttpResponse::s3_error(
            400,
            "RequestTimeout",
            "Your socket connection to the server was not read from or written to within the timeout period.",
        )
    }));

    let client = S3HttpClient::new(srv.endpoint(), "ak".to_string(), "sk".to_string());
    let err = client
        .put_object_advanced(
            "b1",
            "fast.bin",
            bytes::Bytes::from_static(b"payload"),
            false,
        )
        .expect_err("400 RequestTimeout on fast-mode upload must fail after bounded retries");
    assert_eq!(err.code, S3nomiErrorCode::StreamInterrupted);
    assert_eq!(
        srv.request_count(),
        4,
        "400 RequestTimeout must retry at most 3 times (4 total attempts), never SlowDown's 6"
    );
}

#[test]
fn test_v3_stream_truncation_retries_as_stream_interrupted_while_tampering_fails_fast() {
    use crate::crypto_v3::{decrypt_v3_reader_to_writer, StreamEncryptorV3};
    use crate::errors::S3nomiErrorCode;
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};
    use std::io::{Cursor, Read, Seek, SeekFrom};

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
    let srv = TestS3Server::from_responses([
        MockHttpResponse::status(200)
            .with_declared_content_length(cipher.len() as u64)
            .with_body(cipher[..16].to_vec()),
        MockHttpResponse::status(200)
            .with_declared_content_length(cipher.len() as u64)
            .with_body(cipher[..48].to_vec()),
        MockHttpResponse::status(200).with_body(cipher.clone()),
    ]);

    let client = S3HttpClient::new(srv.endpoint(), "ak".to_string(), "sk".to_string());
    let temp_dir = crate::test_support::TempTestDir::new("trunc_retry_test");
    let tmp_path = temp_dir.join("trunc_retry.part");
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
    assert_eq!(written, plaintext.len() as u64);
    assert_eq!(srv.request_count(), 3);
    part_file.seek(SeekFrom::Start(0)).unwrap();
    let mut recovered = Vec::new();
    part_file.read_to_end(&mut recovered).unwrap();
    assert_eq!(recovered, plaintext);

    // 5. End-to-end HTTP `stream_v3_object_to_file` on tampered full-length payload fails fast (1 attempt)
    let tamper_srv =
        TestS3Server::from_responses([MockHttpResponse::status(200).with_body(tampered)]);
    let tamper_client =
        S3HttpClient::new(tamper_srv.endpoint(), "ak".to_string(), "sk".to_string());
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
    assert_eq!(http_tamper_err.code, S3nomiErrorCode::AeadDecryptionFailed);
    assert_eq!(
        tamper_srv.request_count(),
        1,
        "AEAD authentication failure must NOT retry"
    );
}

#[test]
fn test_s3_http_error_classification_eliminates_404_substring_false_positives() {
    use crate::errors::S3nomiErrorCode;

    // 1. Port `:14040` connection refused error contains substring "404" (`14040`),
    //    and MUST NOT be misclassified as `S3nomiErrorCode::NotFound`!
    let probe_ep = crate::test_support::mock_s3::dead_loopback_endpoint_preferring(14040);
    let mut dead_client = S3HttpClient::new(probe_ep, "ak".to_string(), "sk".to_string());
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
fn test_cancellable_work_queue_commit_headers_bounded_range_and_xml_walker_invariants() {
    use crate::errors::{S3nomiError, S3nomiErrorCode};
    use crate::s3_client::types::parse_s3nomi_commit_headers;
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};
    use http::header::{HeaderMap, HeaderValue};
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
    let put_res =
        parsed
            .clone()
            .into_put_result("doc.bin", true, false, 100, Some("xml-etag-1".into()));
    assert_eq!(put_res.etag, "xml-etag-1");
    assert_eq!(put_res.data_map, "autonomi://{\"c\":1}");
    assert_eq!(put_res.batch_offset, 512);
    assert_eq!(put_res.file_length, 4096);
    assert!(!put_res.is_standalone);

    let head_res = parsed.into_head_result("doc.bin", Some(4096));
    assert_eq!(head_res.etag, "hdr-etag-99");
    assert_eq!(head_res.batch_offset, 512);
    assert_eq!(head_res.file_length, 4096);
    assert_eq!(head_res.content_length, Some(4096));

    let downgraded = S3HttpClient::try_downgrade_sync_commit_timeout(
        true,
        true,
        408,
        &hdrs,
        "<Error><Code>RequestTimeout</Code><Message>Upload spooled but timed out</Message></Error>",
        "doc.bin",
        8192,
    )
    .expect("sync 408 explicit spooled message must downgrade to spooled");
    assert_eq!(downgraded.data_map, SPOOLED_DATAMAP);
    assert_eq!(downgraded.etag, "hdr-etag-99");
    assert_eq!(downgraded.batch_offset, 0);
    assert_eq!(downgraded.file_length, 8192);
    assert!(downgraded.is_standalone);

    // 43.1: Bare `<Code>RequestTimeout</Code>`, throughput-floor aborts, idle socket aborts,
    // and rollbacks MUST NEVER be downgraded to `"spooled"` (prevents silent data loss).
    for abort_body in [
        "<Error><Code>RequestTimeout</Code></Error>",
        "<Error><Code>RequestTimeout</Code><Message>Upload stream throughput dropped below 32 KiB/s</Message></Error>",
        "<Error><Code>RequestTimeout</Code><Message>Idle connections closed before upload finished</Message></Error>",
        "<Error><Code>RequestTimeout</Code><Message>Upload spooled but timed out and was rolled back</Message></Error>",
        "<Error><Code>RequestTimeout</Code><Message>Upload aborted by gateway</Message></Error>",
    ] {
        assert!(
            S3HttpClient::try_downgrade_sync_commit_timeout(
                true, true, 408, &hdrs, abort_body, "doc.bin", 8192
            )
            .is_none(),
            "Must NOT downgrade aborted/bare RequestTimeout body: {abort_body}"
        );
    }

    // Explicit `x-s3nomi-spooled: false` overrides even a matching message.
    let mut not_spooled_hdrs = hdrs.clone();
    not_spooled_hdrs.insert("x-s3nomi-spooled", HeaderValue::from_static("false"));
    assert!(S3HttpClient::try_downgrade_sync_commit_timeout(
        true,
        true,
        408,
        &not_spooled_hdrs,
        "<Error><Code>RequestTimeout</Code><Message>Upload spooled but timed out</Message></Error>",
        "doc.bin",
        8192,
    )
    .is_none());

    // Explicit `x-s3nomi-spooled: true` downgrades cleanly even on bare XML.
    let mut spooled_hdrs = hdrs.clone();
    spooled_hdrs.insert("x-s3nomi-spooled", HeaderValue::from_static("true"));
    assert!(S3HttpClient::try_downgrade_sync_commit_timeout(
        true,
        true,
        408,
        &spooled_hdrs,
        "<Error><Code>RequestTimeout</Code></Error>",
        "doc.bin",
        8192,
    )
    .is_some());

    // 43.1: Non-spooled UploadPart RequestTimeout retries up to 3 times and succeeds without abort.
    let retry_srv = TestS3Server::from_responses([
        MockHttpResponse::status(408)
            .with_body(b"<Error><Code>RequestTimeout</Code><Message>Upload stream throughput dropped below 32 KiB/s</Message></Error>".to_vec()),
        MockHttpResponse::status(408)
            .with_body(b"<Error><Code>RequestTimeout</Code><Message>Idle connections closed</Message></Error>".to_vec()),
        MockHttpResponse::status(200)
            .with_header("ETag", "\"part-3-etag\"")
            .with_body(Vec::new()),
    ]);
    let retry_client = S3HttpClient::new(retry_srv.endpoint(), "ak".into(), "sk".into());
    let part_etag = retry_client
        .upload_part(
            "b1",
            "big.bin",
            "uid-1",
            3,
            bytes::Bytes::from_static(b"hello"),
        )
        .expect("upload_part must retry transient RequestTimeout and succeed");
    assert_eq!(part_etag, "part-3-etag");
    assert_eq!(retry_srv.take_requests().len(), 3);

    // 43.1: Clock-skew offset formatting & HTTP `Date` header diagnostic enrichment.
    assert_eq!(
        crate::s3_client::retry::format_clock_skew_offset_message(-42 * 60 * 1_000).as_deref(),
        Some("System clock is 42m behind UTC")
    );
    assert_eq!(
        crate::s3_client::retry::format_clock_skew_offset_message(65 * 60 * 1_000).as_deref(),
        Some("System clock is 1h 5m ahead of UTC")
    );
    let mut skew_hdrs = HeaderMap::new();
    let past_dt = crate::utc_time::UtcDateTime::from_unix_millis(
        crate::utc_time::now_unix_millis() - 45 * 60 * 1_000,
    );
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let dow = WEEKDAYS[(crate::utc_time::days_from_civil(past_dt.year, past_dt.month, past_dt.day)
        .rem_euclid(7)) as usize];
    let date_hdr = format!(
        "{dow}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        past_dt.day,
        MONTHS[(past_dt.month - 1) as usize],
        past_dt.year,
        past_dt.hour,
        past_dt.minute,
        past_dt.second
    );
    skew_hdrs.insert("date", HeaderValue::from_str(&date_hdr).expect("date hdr"));
    let skew_err = S3HttpClient::classify_s3_http_error_with_headers(
        "S3 PUT",
        http::StatusCode::FORBIDDEN,
        &skew_hdrs,
        "<Error><Code>RequestTimeTooSkewed</Code><Message>Request time too skewed</Message></Error>",
    );
    assert_eq!(skew_err.code, S3nomiErrorCode::ClockSkewed);
    assert!(
        skew_err.message.contains("System clock is") && skew_err.message.contains("ahead of UTC"),
        "expected measured clock skew hint in: {}",
        skew_err.message
    );

    assert!(S3HttpClient::try_downgrade_sync_commit_timeout(
        false,
        false,
        408,
        &hdrs,
        "<Error><Code>RequestTimeout</Code></Error>",
        "doc.bin",
        8192,
    )
    .is_none());

    // 3. `get_object_range` oversized 206 (> max_slice) and oversized 200 (> MAX_OBJECT_BYTES) fail fast
    let srv = TestS3Server::from_responses([
        // Requested 4 bytes (0..=3), server sends 6 bytes on 206 without Content-Length
        MockHttpResponse::status(206)
            .without_content_length()
            .with_header("Content-Range", "bytes 0-5/10")
            .with_body(b"ABCDEF".to_vec()),
        // Server ignores Range and declares Content-Length > MAX_OBJECT_BYTES on 200 OK
        MockHttpResponse::status(200).with_declared_content_length(MAX_OBJECT_BYTES + 1),
    ]);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    let over_206 = client.get_object_range("b1", "k1", 0, 3, None).unwrap_err();
    assert_eq!(over_206.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
    let over_200 = client.get_object_range("b1", "k1", 0, 3, None).unwrap_err();
    assert_eq!(over_200.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
    assert_eq!(
        srv.request_count(),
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
    let cp_srv = TestS3Server::from_responses([
        MockHttpResponse::status(200)
            .with_declared_content_length(MAX_CONTROL_PLANE_BODY_BYTES + 1),
        MockHttpResponse::status(200)
            .with_declared_content_length(MAX_CONTROL_PLANE_BODY_BYTES + 1),
        // Truncated `/metrics` wire stream: declares 128 bytes, closes after 24 bytes
        MockHttpResponse::status(200)
            .with_declared_content_length(128)
            .with_body(b"s3nomi_spool_used_bytes ".to_vec()),
    ]);
    let cp_client = S3HttpClient::new(cp_srv.endpoint(), "ak".into(), "sk".into());
    let over_lb = cp_client.list_buckets_with_quota().unwrap_err();
    assert_eq!(over_lb.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
    let over_metrics = cp_client.fetch_metrics(None).unwrap_err();
    assert_eq!(over_metrics.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
    let trunc_metrics = cp_client.fetch_metrics(None).unwrap_err();
    assert_eq!(trunc_metrics.code, S3nomiErrorCode::StreamInterrupted);
    assert_eq!(
        cp_srv.request_count(),
        3,
        "MAX_CONTROL_PLANE_BODY_BYTES overflow and single-shot /metrics truncation must not retry"
    );
}

#[test]
fn test_manifest_stream_filtering_skips_megabyte_datamap_json_and_discards_non_pending_entries() {
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};
    use std::collections::HashSet;

    // Build a >4 MiB manifest JSON array with 256 non-pending committed entries carrying large
    // nested `datamap_json` chunk trees, historical `is_latest: false` versions, an invalid
    // traversal key, and 2 pending keys (`target-a.bin` and `nested/target-b.bin`).
    let big_chunk_hex = "a1b2c3d4e5f60718".repeat(1024); // 16 KiB string per entry -> >4 MiB total
    let mut json = String::with_capacity(5 * 1024 * 1024);
    json.push('[');
    for idx in 0..256usize {
        if idx > 0 {
            json.push(',');
        }
        json.push_str(&format!(
            r#"{{"key":"committed/item-{idx:04}.bin","size":8192,"etag":"\"etag-{idx}\"","datamap":"autonomi://dm-{idx}","datamap_json":{{"version":3,"chunks":[{{"index":0,"address":"{big_chunk_hex}","meta":{{"nested":[1,2,3,true,null]}}}}]}},"batch_offset":0,"file_length":8192,"is_latest":true}}"#
        ));
    }
    // Historical superseded version for `target-a.bin` (`is_latest: false`) must be skipped
    json.push_str(&format!(
        r#",{{"key":"target-a.bin","size":512,"etag":"\"old\"","datamap":"autonomi://superseded-old","datamap_json":{{"blob":"{big_chunk_hex}"}},"is_latest":false}}"#
    ));
    // Ambiguous `is_latest: null` entry followed by authoritative `is_latest: true` entry
    json.push_str(&format!(
        r#",{{"key":"/target-a.bin","size":1024,"etag":"\"cand\"","datamap":"autonomi://candidate-null","datamap_json":{{"blob":"{big_chunk_hex}"}},"is_latest":null}}"#
    ));
    json.push_str(&format!(
        r#",{{"key":"target-a.bin","size":1024,"etag":"\"latest-a\"","datamap":"autonomi://confirmed-a","datamap_json":{{"chunks":["{big_chunk_hex}"]}},"batch_offset":64,"file_length":1024,"is_latest":true}}"#
    ));
    // Second wanted key (still spooled) + invalid traversal key
    json.push_str(
        r#",{"key":"/nested/target-b.bin","size":4096,"etag":"\"spooled-b\"","datamap":"spooled","datamap_json":null,"is_latest":true}"#,
    );
    json.push_str(
        r#",{"key":"../traversal.bin","size":99,"etag":"\"bad\"","datamap":"autonomi://bad","is_latest":true}]"#,
    );
    assert!(
        json.len() > 4 * 1024 * 1024,
        "manifest fixture should exceed 4 MiB on the wire"
    );

    // Also verify retry accumulator reset: attempt 1 emits a valid entry then truncates mid-stream
    // below declared `Content-Length`; attempt 2 serves clean final entry.
    let truncated_first_attempt = br#"[{"key":"target-a.bin","size":1024,"etag":"\"stale-attempt-1\"","datamap":"autonomi://wrong-attempt-1","is_latest":true},{"key":"cut"#.to_vec();
    let clean_second_attempt = br#"[{"key":"target-a.bin","size":1024,"etag":"\"clean-attempt-2\"","datamap":"autonomi://right-attempt-2","is_latest":true}]"#.to_vec();

    let srv = TestS3Server::from_responses([
        MockHttpResponse::status(200)
            .with_header("content-type", "application/json")
            .with_body(json.into_bytes()),
        MockHttpResponse::status(200)
            .with_declared_content_length(4096)
            .with_body(truncated_first_attempt),
        MockHttpResponse::status(200)
            .with_header("content-type", "application/json")
            .with_body(clean_second_attempt),
    ]);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let wanted: HashSet<String> = [
        "target-a.bin".to_string(),
        "nested/target-b.bin".to_string(),
    ]
    .into_iter()
    .collect();

    let filtered = client
        .get_bucket_manifest_for_keys("vault-scale", &wanted)
        .expect("streaming manifest filter should succeed on >4 MiB datamap_json payload");
    assert_eq!(
        filtered.len(),
        2,
        "all 256 non-pending entries and traversal keys must be discarded during streaming"
    );
    let entry_a = filtered.get("target-a.bin").expect("target-a present");
    assert_eq!(entry_a.etag, "latest-a");
    assert_eq!(entry_a.datamap, "autonomi://confirmed-a");
    assert_eq!(entry_a.batch_offset, 64);
    assert_eq!(entry_a.file_length, 1024);

    let entry_b = filtered
        .get("nested/target-b.bin")
        .expect("nested/target-b present");
    assert_eq!(entry_b.datamap, "spooled");
    assert_eq!(entry_b.size, 4096);

    // Empty wanted set skips HTTP call while still validating bucket name
    assert!(client
        .get_bucket_manifest_for_keys("vault-scale", &HashSet::new())
        .unwrap()
        .is_empty());
    assert!(client
        .get_bucket_manifest_for_keys("../bad", &wanted)
        .is_err());

    // Truncated attempt 1 must discard partial state before attempt 2 runs
    let retried = client
        .get_bucket_manifest("vault-scale")
        .expect("attempt 2 should recover cleanly");
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].etag, "clean-attempt-2");
    assert_eq!(retried[0].datamap, "autonomi://right-attempt-2");
}

#[test]
fn test_parse_list_multipart_uploads_xml_root_scoping_timestamps_and_markers() {
    // 1. Namespaced root, CDATA/entities, nested <Initiator>/<Owner> traps, and mixed <Initiated> timestamps
    let xml = "\u{feff}<s3:ListMultipartUploadsResult xmlns:s3=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
        <s3:Bucket>b</s3:Bucket>\
        <s3:IsTruncated>true</s3:IsTruncated>\
        <s3:NextKeyMarker>k2</s3:NextKeyMarker>\
        <s3:NextUploadIdMarker>u2</s3:NextUploadIdMarker>\
        <s3:Upload>\
            <s3:Key><![CDATA[/folder/file & 1.bin]]></s3:Key>\
            <s3:UploadId>u1</s3:UploadId>\
            <s3:Initiator><s3:ID>init-1</s3:ID><s3:Key>trap-key</s3:Key><s3:UploadId>trap-uid</s3:UploadId></s3:Initiator>\
            <s3:Owner><s3:ID>owner-1</s3:ID><s3:Initiated>1999-01-01T00:00:00Z</s3:Initiated></s3:Owner>\
            <s3:Initiated>2026-11-27T12:00:00.250+02:00</s3:Initiated>\
        </s3:Upload>\
        <s3:Upload>\
            <s3:Key>bad-date.bin</s3:Key>\
            <s3:UploadId>u2</s3:UploadId>\
            <s3:Initiated>not-a-timestamp</s3:Initiated>\
        </s3:Upload>\
        <s3:Upload>\
            <s3:Key>missing-date.bin</s3:Key>\
            <s3:UploadId>u3</s3:UploadId>\
        </s3:Upload>\
        <s3:Upload>\
            <s3:Key>empty-uid.bin</s3:Key>\
            <s3:UploadId>   </s3:UploadId>\
            <s3:Initiated>2026-11-27T12:00:00Z</s3:Initiated>\
        </s3:Upload>\
    </s3:ListMultipartUploadsResult>";

    let page = parse_list_multipart_uploads_page_xml(xml)
        .expect("valid ListMultipartUploadsResult should parse");
    assert!(page.is_truncated);
    assert_eq!(page.next_key_marker.as_deref(), Some("k2"));
    assert_eq!(page.next_upload_id_marker.as_deref(), Some("u2"));
    assert_eq!(page.uploads.len(), 3);
    assert_eq!(page.uploads[0].key, "folder/file & 1.bin");
    assert_eq!(page.uploads[0].upload_id, "u1");
    let expected_ms = UtcDateTime::parse_rfc3339("2026-11-27T10:00:00.250Z")
        .unwrap()
        .timestamp_millis();
    assert_eq!(page.uploads[0].initiated_ms, Some(expected_ms));
    // Malformed or missing <Initiated> must remain None (NEVER 0 / UNIX_EPOCH)
    assert_eq!(page.uploads[1].upload_id, "u2");
    assert_eq!(page.uploads[1].initiated_ms, None);
    assert_eq!(page.uploads[2].upload_id, "u3");
    assert_eq!(page.uploads[2].initiated_ms, None);

    // 2. Empty root <ListMultipartUploadsResult/> is accepted
    let empty_page = parse_list_multipart_uploads_page_xml("<ListMultipartUploadsResult/>")
        .expect("empty root should be allowed");
    assert!(empty_page.uploads.is_empty());
    assert!(!empty_page.is_truncated);

    // 3. Rejects IsTruncated=true without markers
    let err = parse_list_multipart_uploads_page_xml(
        "<ListMultipartUploadsResult><IsTruncated>true</IsTruncated></ListMultipartUploadsResult>",
    )
    .expect_err("truncated page without markers must fail");
    assert!(err.message.contains("missing"));

    // 4. Rejects wrong root element
    assert!(parse_list_multipart_uploads_page_xml("<ListBucketResult/>").is_err());
}

#[test]
fn test_s3_client_list_multipart_uploads_pagination_fallbacks_and_errors() {
    use crate::errors::S3nomiErrorCode;
    use crate::test_support::mock_s3::{MockHttpResponse, MockS3Store, TestS3Server};

    // 1. Multi-page stateful pagination on TestS3Server
    let mut store = MockS3Store {
        list_uploads_page_size: Some(2),
        ..MockS3Store::default()
    };
    store.seed_multipart_upload("mpu-b", "a.bin", "uid-1", "2026-11-25T00:00:00Z");
    store.seed_multipart_upload("mpu-b", "b.bin", "uid-2", "2026-11-26T00:00:00Z");
    store.seed_multipart_upload("mpu-b", "b.bin", "uid-3", "2026-11-27T00:00:00Z");
    store.seed_multipart_upload("other-b", "z.bin", "uid-9", "2026-11-25T00:00:00Z");
    let srv = TestS3Server::start_with_store_and_hook(store, None);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let listed = client
        .list_multipart_uploads("mpu-b")
        .expect("paginated list_multipart_uploads should succeed");
    assert_eq!(listed.len(), 3);
    assert_eq!(
        listed
            .iter()
            .map(|u| u.upload_id.as_str())
            .collect::<Vec<_>>(),
        vec!["uid-1", "uid-2", "uid-3"]
    );
    let get_reqs: Vec<_> = srv
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "GET" && r.path == "/mpu-b")
        .collect();
    assert_eq!(
        get_reqs.len(),
        2,
        "expected 2 paginated GET ?uploads= calls"
    );
    assert!(get_reqs[0].has_query_flag("uploads"));
    assert_eq!(get_reqs[1].query_param("key-marker"), Some("b.bin"));
    assert_eq!(get_reqs[1].query_param("upload-id-marker"), Some("uid-2"));

    // 2. Duplicate cursor loop guard
    let dup_srv = TestS3Server::from_responses([
        MockHttpResponse::status(200).with_xml(
            "<ListMultipartUploadsResult><IsTruncated>true</IsTruncated>\
             <NextKeyMarker>k1</NextKeyMarker><NextUploadIdMarker>u1</NextUploadIdMarker>\
             <Upload><Key>k1</Key><UploadId>u1</UploadId></Upload></ListMultipartUploadsResult>",
        ),
        MockHttpResponse::status(200).with_xml(
            "<ListMultipartUploadsResult><IsTruncated>true</IsTruncated>\
             <NextKeyMarker>k1</NextKeyMarker><NextUploadIdMarker>u1</NextUploadIdMarker>\
             <Upload><Key>k1</Key><UploadId>u1</UploadId></Upload></ListMultipartUploadsResult>",
        ),
    ]);
    let dup_client = S3HttpClient::new(dup_srv.endpoint(), "ak".into(), "sk".into());
    let dup_err = dup_client
        .list_multipart_uploads("b")
        .expect_err("duplicate pagination cursor must fail");
    assert!(dup_err.message.contains("duplicate pagination cursor"));

    // 3. Graceful 404 NoSuchBucket / NotFound and 501 NotImplemented + retry on 503 SlowDown + fail on 403/401/500
    let fallback_srv = TestS3Server::from_responses([
        MockHttpResponse::s3_error(404, "NoSuchBucket", "no such bucket"),
        MockHttpResponse::s3_error(404, "NotFound", "not found"),
        MockHttpResponse::s3_error(501, "NotImplemented", "not implemented"),
        MockHttpResponse::s3_error(503, "SlowDown", "slow down"),
        MockHttpResponse::status(200).with_xml("<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>"),
        MockHttpResponse::s3_error(403, "AccessDenied", "denied"),
        MockHttpResponse::s3_error(401, "Unauthorized", "unauthorized"),
        MockHttpResponse::s3_error(500, "InternalError", "server err"),
    ]);
    let fb_client = S3HttpClient::new(fallback_srv.endpoint(), "ak".into(), "sk".into());
    assert!(fb_client.list_multipart_uploads("b").unwrap().is_empty());
    assert!(fb_client.list_multipart_uploads("b").unwrap().is_empty());
    assert!(fb_client.list_multipart_uploads("b").unwrap().is_empty());
    assert!(fb_client.list_multipart_uploads("b").unwrap().is_empty());
    assert_eq!(
        fb_client.list_multipart_uploads("b").unwrap_err().code,
        S3nomiErrorCode::AuthFailed
    );
    assert_eq!(
        fb_client.list_multipart_uploads("b").unwrap_err().code,
        S3nomiErrorCode::AuthFailed
    );
    assert_eq!(
        fb_client.list_multipart_uploads("b").unwrap_err().code,
        S3nomiErrorCode::Internal
    );

    // 4. Cancellation check
    fb_client.set_cancelled(true);
    assert_eq!(
        fb_client.list_multipart_uploads("b").unwrap_err().code,
        S3nomiErrorCode::Cancelled
    );
}

#[test]
fn test_scoped_cancel_isolates_buckets_and_transfer_groups_while_endpoint_cascades() {
    use super::cancel::{
        cancel_bucket_transfers, cancel_endpoint_transfers, cancel_transfer_group,
        current_bucket_cancel_flag, current_endpoint_cancel_flag, register_transfer_group_flag,
        release_transfer_group,
    };

    let ep1 = "http://127.0.0.1:49101";
    let ep2 = "http://127.0.0.1:49102";

    let ep1_flag = current_endpoint_cancel_flag(ep1);
    let ep2_flag = current_endpoint_cancel_flag(ep2);
    let bucket_a_flag = current_bucket_cancel_flag(ep1, "bucket-a");
    let bucket_b_flag = current_bucket_cancel_flag(ep1, "bucket-b");

    let g1 = register_transfer_group_flag(ep1, "bucket-a", "grp_31_7_a1");
    let g2 = register_transfer_group_flag(ep1, "bucket-a", "grp_31_7_a2");
    let gb = register_transfer_group_flag(ep1, "bucket-b", "grp_31_7_b1");
    let gep2 = register_transfer_group_flag(ep2, "bucket-a", "grp_31_7_ep2");

    assert!(!ep1_flag.load(Ordering::Acquire));
    assert!(!bucket_a_flag.load(Ordering::Acquire));
    assert!(!g1.load(Ordering::Acquire));

    // 1. Cancel transfer group g1: ONLY g1 aborts; sibling g2 in same bucket, bucket-b, ep1, and ep2 stay active
    cancel_transfer_group("grp_31_7_a1");
    assert!(g1.load(Ordering::Acquire));
    assert!(!g2.load(Ordering::Acquire));
    assert!(!gb.load(Ordering::Acquire));
    assert!(!bucket_a_flag.load(Ordering::Acquire));
    assert!(!bucket_b_flag.load(Ordering::Acquire));
    assert!(!ep1_flag.load(Ordering::Acquire));
    assert!(!ep2_flag.load(Ordering::Acquire));
    assert!(!gep2.load(Ordering::Acquire));

    // Late registration of recently cancelled group returns pre-cancelled flag
    let g1_late = register_transfer_group_flag(ep1, "bucket-a", "grp_31_7_a1");
    assert!(g1_late.load(Ordering::Acquire));

    // 2. Cancel bucket-a: bucket_a_flag and g2 abort; bucket-b, gb, ep1_flag, and ep2 stay active
    let bucket_a_fresh = cancel_bucket_transfers(ep1, "bucket-a");
    assert!(bucket_a_flag.load(Ordering::Acquire));
    assert!(g2.load(Ordering::Acquire));
    assert!(!bucket_a_fresh.load(Ordering::Acquire));
    assert!(!bucket_b_flag.load(Ordering::Acquire));
    assert!(!gb.load(Ordering::Acquire));
    assert!(!ep1_flag.load(Ordering::Acquire));
    assert!(!ep2_flag.load(Ordering::Acquire));
    assert!(!gep2.load(Ordering::Acquire));

    // 3. Cancel endpoint ep1: cascades to bucket-a fresh, bucket-b, gb, and ep1_flag; ep2 stays untouched
    let ep1_fresh = cancel_endpoint_transfers(ep1);
    assert!(ep1_flag.load(Ordering::Acquire));
    assert!(!ep1_fresh.load(Ordering::Acquire));
    assert!(bucket_a_fresh.load(Ordering::Acquire));
    assert!(bucket_b_flag.load(Ordering::Acquire));
    assert!(gb.load(Ordering::Acquire));
    assert!(!ep2_flag.load(Ordering::Acquire));
    assert!(!gep2.load(Ordering::Acquire));

    // Clean release on unused group does not panic or affect ep2
    release_transfer_group("grp_31_7_ep2");
    assert!(!gep2.load(Ordering::Acquire));
}

static PROXY_ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct ProxyEnvGuard {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    saved_explicit_proxy: Option<(String, bool)>,
    saved_active_endpoint: Option<String>,
    saved_allow_direct_udp: bool,
    saved_explicit_privacy_proxy: bool,
    saved_os_proxy_cache: Option<OsProxyCacheEntry>,
    _pp_lock: std::sync::RwLockWriteGuard<'static, ()>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl ProxyEnvGuard {
    const KEYS: [&'static str; 8] = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ];

    fn acquire_cleared() -> Self {
        let lock = PROXY_ENV_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pp_lock = crate::s3_utils::privacy_proxy_test_write_lock();
        let saved = Self::KEYS
            .iter()
            .map(|&k| (k, std::env::var_os(k)))
            .collect::<Vec<_>>();
        for k in Self::KEYS {
            std::env::remove_var(k);
        }
        let saved_explicit_proxy =
            explicit_proxy_url_global().map(|u| (u, explicit_proxy_allows_loopback_global()));
        let saved_active_endpoint = active_endpoint_global();
        let saved_allow_direct_udp = crate::s3_utils::allow_direct_udp_with_proxy_global();
        let saved_explicit_privacy_proxy = crate::s3_utils::explicit_privacy_proxy_read_global();
        let saved_os_proxy_cache = os_proxy_cache()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let _ = set_explicit_proxy_url_global(None);
        set_active_endpoint_global(None);
        crate::s3_utils::set_allow_direct_udp_with_proxy_global(false);
        crate::s3_utils::set_privacy_proxy_read_global(false);
        Self {
            saved,
            saved_explicit_proxy,
            saved_active_endpoint,
            saved_allow_direct_udp,
            saved_explicit_privacy_proxy,
            saved_os_proxy_cache,
            _pp_lock: pp_lock,
            _lock: lock,
        }
    }
}

impl Drop for ProxyEnvGuard {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..) {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        match self.saved_explicit_proxy.take() {
            Some((url, allow_loopback)) => {
                let _ = set_explicit_proxy_url_global_with_loopback(Some(&url), allow_loopback);
            }
            None => {
                let _ = set_explicit_proxy_url_global(None);
            }
        }
        set_active_endpoint_global(self.saved_active_endpoint.as_deref());
        crate::s3_utils::set_allow_direct_udp_with_proxy_global(self.saved_allow_direct_udp);
        crate::s3_utils::set_privacy_proxy_read_global(self.saved_explicit_privacy_proxy);
        *os_proxy_cache().write().unwrap_or_else(|e| e.into_inner()) =
            self.saved_os_proxy_cache.take();
    }
}

#[test]
fn test_s3_client_loopback_bypasses_http_proxy_without_no_proxy() {
    use crate::test_support::mock_s3::TestS3Server;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let trap_listener = TcpListener::bind("127.0.0.1:0").expect("bind trap proxy");
    let trap_addr = trap_listener.local_addr().unwrap();
    trap_listener.set_nonblocking(true).unwrap();

    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_stop = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&trap_hits);
    let stop_bg = Arc::clone(&trap_stop);
    let trap_handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match trap_listener.accept() {
                Ok((mut stream, _)) => {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let body = b"Direct IP access is not allowed";
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(body);
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let _env_guard = ProxyEnvGuard::acquire_cleared();
    let trap_proxy_url = format!("http://127.0.0.1:{}", trap_addr.port());
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        std::env::set_var(key, &trap_proxy_url);
    }

    // Confirm proxy env vars are active for non-loopback URLs while NO_PROXY is unset
    assert_eq!(
        resolve_proxy_for_url(&url::Url::parse("http://example.com/").unwrap()).as_deref(),
        Some(trap_proxy_url.as_str())
    );

    let srv = TestS3Server::start();
    let ip_ep = srv.endpoint();
    let port = url::Url::parse(&ip_ep).unwrap().port().unwrap();
    let localhost_ep = format!("http://localhost:{port}");

    // 1. 127.0.0.1 requests bypass trap proxy even with NO_PROXY unset
    let ip_client = S3HttpClient::new(ip_ep, "ak".into(), "sk".into());
    ip_client
        .put_object_advanced(
            "loopback-b",
            "obj.bin",
            bytes::Bytes::from_static(b"loopback-payload"),
            false,
        )
        .expect("127.0.0.1 PUT must bypass HTTP_PROXY");
    assert_eq!(
        ip_client
            .get_object("loopback-b", "obj.bin")
            .expect("127.0.0.1 GET must bypass HTTP_PROXY"),
        b"loopback-payload"
    );

    // 2. localhost requests bypass trap proxy even with explicit empty NO_PROXY=""
    std::env::set_var("NO_PROXY", "");
    std::env::set_var("no_proxy", "");
    let localhost_client = S3HttpClient::new(localhost_ep, "ak".into(), "sk".into());
    assert!(localhost_client
        .list_buckets()
        .expect("localhost ListBuckets must bypass HTTP_PROXY")
        .contains(&"loopback-b".to_string()));
    assert_eq!(
        localhost_client
            .get_object("loopback-b", "obj.bin")
            .expect("localhost GET must bypass HTTP_PROXY"),
        b"loopback-payload"
    );

    trap_stop.store(true, Ordering::Release);
    let _ = trap_handle.join();

    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "trap proxy must receive 0 connections for loopback targets"
    );
}

#[test]
fn test_s3_client_proxy_selection_respects_no_proxy_and_loopback_rules() {
    use std::collections::HashMap;

    let env_lookup = |vars: &[(&str, &str)]| {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    };

    // 1. Non-loopback HTTPS / HTTP routing + NO_PROXY exclusions
    let corp_env = env_lookup(&[
        ("HTTPS_PROXY", "https://proxy.corp:8443"),
        ("HTTP_PROXY", "http://proxy.corp:8080"),
    ]);
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://example.com/bucket/key").unwrap(),
            &corp_env
        )
        .as_deref(),
        Some("https://proxy.corp:8443")
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("http://example.com/bucket/key").unwrap(),
            &corp_env
        )
        .as_deref(),
        Some("http://proxy.corp:8080")
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("http://localhost.attacker.com/").unwrap(),
            &corp_env
        )
        .as_deref(),
        Some("http://proxy.corp:8080"),
        "localhost.attacker.com is NOT loopback and must still use HTTP_PROXY"
    );

    // Loopback targets unconditionally return None even without NO_PROXY
    for loopback_url in [
        "http://127.0.0.1:9120/",
        "https://127.0.0.1:9120/",
        "http://127.0.1.1:9120/",
        "http://[::1]:9120/",
        "https://[::1]:9120/",
        "http://[::ffff:127.0.0.1]:9120/",
        "http://localhost:9120/",
        "https://localhost:9120/",
        "http://LOCALHOST.:9120/",
        "http://sub.localhost:9120/",
    ] {
        assert_eq!(
            resolve_proxy_for_url_with(&url::Url::parse(loopback_url).unwrap(), &corp_env),
            None,
            "expected None proxy for loopback URL {loopback_url}"
        );
    }

    // 2. ALL_PROXY fallback for HTTPS & HTTP
    let all_proxy_env = env_lookup(&[("all_proxy", "socks5://socks.corp:1080")]);
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://example.com/").unwrap(),
            &all_proxy_env
        )
        .as_deref(),
        Some("socks5://socks.corp:1080")
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("http://127.0.1.1:8080/").unwrap(),
            &all_proxy_env
        ),
        None
    );

    // 3. NO_PROXY domain, leading-dot, IP, CIDR, port, and boundary matching
    let no_proxy_env = env_lookup(&[
        ("HTTPS_PROXY", "https://proxy.corp:8443"),
        (
            "NO_PROXY",
            "example.com, .internal.net, 10.0.0.0/8, 192.168.1.42, custom.tld:8443",
        ),
    ]);
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://example.com/").unwrap(),
            &no_proxy_env
        ),
        None
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://sub.example.com/").unwrap(),
            &no_proxy_env
        ),
        None
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://notexample.com/").unwrap(),
            &no_proxy_env
        )
        .as_deref(),
        Some("https://proxy.corp:8443")
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://gw.internal.net/").unwrap(),
            &no_proxy_env
        ),
        None
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://10.20.30.40/").unwrap(),
            &no_proxy_env
        ),
        None
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://192.168.1.42/").unwrap(),
            &no_proxy_env
        ),
        None
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://192.168.1.43/").unwrap(),
            &no_proxy_env
        )
        .as_deref(),
        Some("https://proxy.corp:8443")
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://custom.tld:8443/").unwrap(),
            &no_proxy_env
        ),
        None
    );
    assert_eq!(
        resolve_proxy_for_url_with(
            &url::Url::parse("https://custom.tld:9443/").unwrap(),
            &no_proxy_env
        )
        .as_deref(),
        Some("https://proxy.corp:8443")
    );

    // 4. Verify process-env wrapper `resolve_proxy_for_url` under Mutex guard
    let _env_guard = ProxyEnvGuard::acquire_cleared();
    std::env::set_var("HTTPS_PROXY", "http://env-proxy.corp:3128");
    assert_eq!(
        resolve_proxy_for_url(&url::Url::parse("https://example.com/").unwrap()).as_deref(),
        Some("http://env-proxy.corp:3128")
    );
    std::env::set_var("NO_PROXY", "example.com");
    assert_eq!(
        resolve_proxy_for_url(&url::Url::parse("https://example.com/").unwrap()),
        None
    );
    assert_eq!(
        resolve_proxy_for_url(&url::Url::parse("http://127.0.1.1:8080/").unwrap()),
        None
    );
}

#[test]
fn env_proxy_suppresses_direct_udp_for_non_loopback_endpoints_and_session() {
    use crate::api::client::{ConnectionConfig, S3nomiSession};
    use crate::s3_utils::{explicit_privacy_proxy_read_global, privacy_proxy_read_global};
    use crate::transfer_engine::{verify_committed_datamap_spot_check, VaultCommitDisposition};

    let _env_guard = ProxyEnvGuard::acquire_cleared();

    // ALL_PROXY activates automatic UDP suppression without clobbering raw opt-in toggle.
    std::env::set_var("ALL_PROXY", "socks5h://127.0.0.1:9050");
    assert!(!explicit_privacy_proxy_read_global());
    assert!(privacy_proxy_read_global());
    assert!(effective_proxy_suppresses_direct_udp());
    assert!(effective_proxy_suppresses_direct_udp_for_endpoint(Some(
        "https://s3.s3nomi.net"
    )));
    assert!(effective_proxy_suppresses_direct_udp_for_endpoint(Some(
        s3nomi_loader_verify::DEFAULT_RELEASE_MANIFEST_URL
    )));

    let mut remote_cfg = ConnectionConfig::default_config();
    remote_cfg.endpoint = "https://s3.s3nomi.net".to_string();
    let remote_session = S3nomiSession::new(remote_cfg);
    assert!(
        remote_session.privacy_proxy_read(),
        "non-loopback session must auto-enable privacy_proxy_read when ALL_PROXY is set"
    );
    assert_eq!(
        verify_committed_datamap_spot_check(
            "https://s3.s3nomi.net",
            &[],
            "autonomi://0000000000000000000000000000000000000000000000000000000000000001",
            0,
            64,
            None,
        )
        .expect("spot check should skip cleanly under ALL_PROXY"),
        VaultCommitDisposition::SkippedPrivacyProxyActive
    );

    // HTTPS_PROXY suppresses direct UDP for remote HTTPS endpoints.
    std::env::remove_var("ALL_PROXY");
    std::env::set_var("HTTPS_PROXY", "http://proxy.example:8080");
    assert!(privacy_proxy_read_global());
    assert!(remote_session.privacy_proxy_read());
    assert!(effective_proxy_suppresses_direct_udp_for_endpoint(Some(
        "https://s3.s3nomi.net"
    )));
    assert!(!effective_proxy_suppresses_direct_udp_for_endpoint(Some(
        "http://remote.example:8080"
    )));

    // HTTP_PROXY suppresses non-loopback HTTP endpoints and endpoint-less checks,
    // while not falsely suppressing HTTPS when HTTPS_PROXY and ALL_PROXY are unset.
    std::env::remove_var("HTTPS_PROXY");
    std::env::set_var("HTTP_PROXY", "http://proxy.example:8080");
    assert!(privacy_proxy_read_global());
    assert!(effective_proxy_suppresses_direct_udp_for_endpoint(Some(
        "http://remote.example:8080"
    )));
    assert!(!effective_proxy_suppresses_direct_udp_for_endpoint(Some(
        "https://s3.s3nomi.net"
    )));
    assert!(!remote_session.privacy_proxy_read());
    assert!(!explicit_privacy_proxy_read_global());
}

#[test]
fn loopback_and_no_proxy_endpoints_bypass_env_proxy_udp_suppression() {
    use crate::api::client::{ConnectionConfig, S3nomiSession};
    use crate::s3_utils::privacy_proxy_read_global;

    let _env_guard = ProxyEnvGuard::acquire_cleared();
    std::env::set_var("ALL_PROXY", "socks5h://127.0.0.1:9050");
    std::env::set_var("HTTPS_PROXY", "http://proxy.example:8080");

    // Loopback targets do not falsely trip remote env-proxy suppression.
    for loopback in [
        "http://127.0.0.1:9120",
        "http://[::1]:9120",
        "http://localhost:9120",
    ] {
        set_active_endpoint_global(Some(loopback));
        assert!(
            !privacy_proxy_read_global(),
            "loopback endpoint {loopback} must bypass env proxy UDP suppression"
        );
        let mut cfg = ConnectionConfig::default_config();
        cfg.endpoint = loopback.to_string();
        let session = S3nomiSession::new(cfg);
        assert!(!session.privacy_proxy_read());
    }

    // NO_PROXY-matched active endpoint bypasses env proxy suppression while non-matched stays suppressed.
    std::env::set_var("NO_PROXY", "s3.s3nomi.net, .internal.example");
    set_active_endpoint_global(Some("https://s3.s3nomi.net"));
    assert!(!privacy_proxy_read_global());
    assert!(!effective_proxy_suppresses_direct_udp_for_endpoint(Some(
        "https://gw.internal.example"
    )));
    set_active_endpoint_global(Some("https://other.example"));
    assert!(privacy_proxy_read_global());

    // Wildcard NO_PROXY bypasses even when no active endpoint is recorded.
    set_active_endpoint_global(None);
    std::env::set_var("NO_PROXY", "*");
    assert!(!privacy_proxy_read_global());

    // Explicit proxy opting into allow_loopback_target still suppresses UDP on loopback.
    set_explicit_proxy_url_global_with_loopback(Some("socks5h://127.0.0.1:9050"), true)
        .expect("set explicit proxy with loopback");
    assert!(effective_proxy_suppresses_direct_udp_for_endpoint(Some(
        "http://127.0.0.1:9120"
    )));
}

#[test]
fn session_update_config_syncs_active_endpoint_for_env_proxy_suppression() {
    use crate::api::client::{ConnectionConfig, S3nomiSession};
    use crate::s3_utils::privacy_proxy_read_global;

    let _env_guard = ProxyEnvGuard::acquire_cleared();
    std::env::set_var("HTTPS_PROXY", "http://proxy.example:8080");
    assert!(privacy_proxy_read_global());

    let session = S3nomiSession::new(ConnectionConfig::default_config());

    let mut loopback_cfg = ConnectionConfig::default_config();
    loopback_cfg.endpoint = "http://127.0.0.1:9120".to_string();
    session.update_config(loopback_cfg);
    assert_eq!(
        active_endpoint_global().as_deref(),
        Some("http://127.0.0.1:9120")
    );
    assert!(
        !privacy_proxy_read_global(),
        "loopback S3nomiSession endpoint must prevent oob_router/vault_epoch from suppressing QUIC under HTTPS_PROXY"
    );
    assert!(!session.privacy_proxy_read());

    let mut remote_cfg = ConnectionConfig::default_config();
    remote_cfg.endpoint = "https://s3.s3nomi.net".to_string();
    session.update_config(remote_cfg);
    assert_eq!(
        active_endpoint_global().as_deref(),
        Some("https://s3.s3nomi.net")
    );
    assert!(
        privacy_proxy_read_global(),
        "remote HTTPS S3nomiSession endpoint must suppress direct QUIC under HTTPS_PROXY"
    );
    assert!(session.privacy_proxy_read());

    let mut ipv6_loopback_cfg = ConnectionConfig::default_config();
    ipv6_loopback_cfg.endpoint = "http://[::1]:9120".to_string();
    session.update_config(ipv6_loopback_cfg);
    assert!(!privacy_proxy_read_global());
    assert!(!session.privacy_proxy_read());
}

#[test]
fn allow_direct_udp_with_proxy_overrides_automatic_suppression_but_preserves_explicit_toggle() {
    use crate::api::client::{ConnectionConfig, S3nomiSession};
    use crate::s3_utils::{
        allow_direct_udp_with_proxy_global, privacy_proxy_read_global,
        set_allow_direct_udp_with_proxy_global, set_privacy_proxy_read_global,
    };

    let _env_guard = ProxyEnvGuard::acquire_cleared();
    std::env::set_var("ALL_PROXY", "socks5h://127.0.0.1:9050");
    set_explicit_proxy_url_global(Some("socks5h://127.0.0.1:9050")).expect("set explicit proxy");
    assert!(!allow_direct_udp_with_proxy_global());
    assert!(privacy_proxy_read_global());

    let mut remote_cfg = ConnectionConfig::default_config();
    remote_cfg.endpoint = "https://s3.s3nomi.net".to_string();
    let remote_session = S3nomiSession::new(remote_cfg);
    assert!(remote_session.privacy_proxy_read());

    set_allow_direct_udp_with_proxy_global(true);
    assert!(allow_direct_udp_with_proxy_global());
    assert!(!privacy_proxy_read_global());
    assert!(!effective_proxy_suppresses_direct_udp());
    assert!(!remote_session.privacy_proxy_read());

    // Explicit manual privacy_proxy_read toggle remains respected even when direct-UDP bypass is set.
    set_privacy_proxy_read_global(true);
    assert!(privacy_proxy_read_global());
    assert!(remote_session.privacy_proxy_read());
}

#[test]
fn verify_committed_datamap_spot_check_suppresses_udp_for_remote_endpoint_with_loopback_active_endpoint(
) {
    use crate::transfer_engine::{verify_committed_datamap_spot_check, VaultCommitDisposition};

    let _env_guard = ProxyEnvGuard::acquire_cleared();
    std::env::set_var("HTTPS_PROXY", "http://proxy.example:8080");
    set_active_endpoint_global(Some("http://127.0.0.1:9120"));

    let disposition = verify_committed_datamap_spot_check(
        "https://s3.s3nomi.net",
        &[],
        "autonomi://deadbeef",
        0,
        64,
        None,
    )
    .expect("spot check must skip cleanly rather than probe UDP");
    assert_eq!(
        disposition,
        VaultCommitDisposition::SkippedPrivacyProxyActive
    );
}

#[test]
fn windows_wininet_proxy_parser_handles_single_per_scheme_and_override_bypass() {
    let single = parse_windows_wininet_proxy_config(
        "127.0.0.1:7890",
        Some("localhost;127.*;<local>;*.corp.example"),
    )
    .expect("parse single WinINET proxy");
    assert_eq!(single.http.as_deref(), Some("http://127.0.0.1:7890/"));
    assert_eq!(single.https.as_deref(), Some("http://127.0.0.1:7890/"));
    assert_eq!(single.socks, None);
    assert_eq!(
        single.proxy_for_url(&url::Url::parse("https://s3.s3nomi.net").unwrap()),
        Some("http://127.0.0.1:7890/".to_string())
    );
    assert_eq!(
        single.proxy_for_url(&url::Url::parse("https://api.corp.example").unwrap()),
        None
    );
    assert_eq!(
        single.proxy_for_url(&url::Url::parse("https://evilcorp.example").unwrap()),
        Some("http://127.0.0.1:7890/".to_string())
    );
    assert_eq!(
        single.proxy_for_url(&url::Url::parse("http://intranet/").unwrap()),
        None
    );
    assert_eq!(
        single.proxy_for_url(&url::Url::parse("http://127.0.0.9:8080/").unwrap()),
        None
    );

    let multi = parse_windows_wininet_proxy_config(
        "http=127.0.0.1:8080;https=127.0.0.1:8443;socks=127.0.0.1:1080",
        None,
    )
    .expect("parse per-scheme WinINET proxy");
    assert_eq!(multi.http.as_deref(), Some("http://127.0.0.1:8080/"));
    assert_eq!(multi.https.as_deref(), Some("http://127.0.0.1:8443/"));
    assert_eq!(multi.socks.as_deref(), Some("socks5h://127.0.0.1:1080"));
    assert_eq!(
        multi.proxy_for_url(&url::Url::parse("http://remote.example").unwrap()),
        Some("http://127.0.0.1:8080/".to_string())
    );
    assert_eq!(
        multi.proxy_for_url(&url::Url::parse("https://remote.example").unwrap()),
        Some("http://127.0.0.1:8443/".to_string())
    );

    let socks_only = parse_windows_wininet_proxy_config("socks=127.0.0.1:1080", None)
        .expect("parse socks-only WinINET proxy");
    assert_eq!(
        socks_only.proxy_for_url(&url::Url::parse("https://s3.s3nomi.net").unwrap()),
        Some("socks5h://127.0.0.1:1080".to_string())
    );

    assert_eq!(parse_windows_wininet_proxy_config("   ", None), None);
    assert_eq!(
        parse_windows_wininet_proxy_config("ftp=127.0.0.1:2121", None),
        None
    );
}

#[test]
fn macos_scutil_proxy_parser_handles_enabled_disabled_ipv6_and_exceptions_list() {
    let scutil_output = r#"
<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
    2 : localhost
  }
  HTTPEnable : 1
  HTTPProxy : 127.0.0.1
  HTTPPort : 7890
  HTTPSEnable : 0
  HTTPSProxy : 127.0.0.1
  HTTPSPort : 7899
  SOCKSEnable : 1
  SOCKSProxy : ::1
  SOCKSPort : 7891
}
"#;
    let parsed = parse_macos_scutil_proxy_output(scutil_output).expect("parse scutil output");
    assert_eq!(parsed.http.as_deref(), Some("http://127.0.0.1:7890/"));
    assert_eq!(parsed.https, None);
    assert_eq!(parsed.socks.as_deref(), Some("socks5h://[::1]:7891"));
    assert_eq!(
        parsed.proxy_for_url(&url::Url::parse("http://remote.example").unwrap()),
        Some("http://127.0.0.1:7890/".to_string())
    );
    assert_eq!(
        parsed.proxy_for_url(&url::Url::parse("https://s3.s3nomi.net").unwrap()),
        Some("socks5h://[::1]:7891".to_string())
    );
    assert_eq!(
        parsed.proxy_for_url(&url::Url::parse("http://printer.local").unwrap()),
        None
    );
    assert_eq!(
        parsed.proxy_for_url(&url::Url::parse("http://169.254.169.254/latest").unwrap()),
        None
    );

    let disabled_output = r#"
<dictionary> {
  HTTPEnable : 0
  HTTPProxy : 127.0.0.1
  HTTPPort : 7890
  HTTPSEnable : 0
  SOCKSEnable : 0
}
"#;
    assert_eq!(parse_macos_scutil_proxy_output(disabled_output), None);
}

#[test]
fn os_system_proxy_fallback_honors_explicit_env_loopback_and_bypass_precedence() {
    let _env_guard = ProxyEnvGuard::acquire_cleared();
    let os_cfg =
        parse_windows_wininet_proxy_config("127.0.0.1:7890", Some("*.internal.example;10.0.0.0/8"))
            .expect("os cfg");
    let empty_env = |_: &str| None;

    // Loopback target bypasses OS system proxy.
    assert_eq!(
        resolve_proxy_for_url_with_os(
            &url::Url::parse("http://127.0.0.1:9120").unwrap(),
            empty_env,
            Some(&os_cfg),
        ),
        None
    );

    // Remote non-bypassed target uses OS system proxy when no env or explicit proxy is set.
    assert_eq!(
        resolve_proxy_for_url_with_os(
            &url::Url::parse("https://s3.s3nomi.net").unwrap(),
            empty_env,
            Some(&os_cfg),
        ),
        Some("http://127.0.0.1:7890/".to_string())
    );

    // OS bypass list skips matching hosts and CIDRs.
    assert_eq!(
        active_env_or_explicit_proxy_for_endpoint_with_os(
            Some("https://svc.internal.example"),
            empty_env,
            Some(&os_cfg),
        ),
        None
    );
    assert_eq!(
        active_env_or_explicit_proxy_for_endpoint_with_os(
            Some("http://10.4.5.6:8080"),
            empty_env,
            Some(&os_cfg),
        ),
        None
    );

    // NO_PROXY bypasses OS system proxy as well.
    let no_proxy_env = |k: &str| (k == "NO_PROXY").then(|| "s3.s3nomi.net".to_string());
    assert_eq!(
        resolve_proxy_for_url_with_os(
            &url::Url::parse("https://s3.s3nomi.net").unwrap(),
            no_proxy_env,
            Some(&os_cfg),
        ),
        None
    );

    // Any env proxy var takes precedence over OS system proxy fallback.
    let http_only_env = |k: &str| (k == "HTTP_PROXY").then(|| "http://env-proxy:3128".to_string());
    assert_eq!(
        resolve_proxy_for_url_with_os(
            &url::Url::parse("http://remote.example").unwrap(),
            http_only_env,
            Some(&os_cfg),
        ),
        Some("http://env-proxy:3128".to_string())
    );
    assert_eq!(
        resolve_proxy_for_url_with_os(
            &url::Url::parse("https://s3.s3nomi.net").unwrap(),
            http_only_env,
            Some(&os_cfg),
        ),
        None
    );

    // Explicit proxy takes highest precedence over OS system proxy.
    set_explicit_proxy_url_global(Some("socks5h://127.0.0.1:9050")).expect("set explicit proxy");
    assert_eq!(
        resolve_proxy_for_url_with_os(
            &url::Url::parse("https://s3.s3nomi.net").unwrap(),
            empty_env,
            Some(&os_cfg),
        ),
        Some("socks5h://127.0.0.1:9050".to_string())
    );
}

#[test]
fn win32_hkey_current_user_bits_sign_extends_on_64_bit_targets() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(
        WIN32_HKEY_CURRENT_USER_BITS as u64,
        0xFFFF_FFFF_8000_0001u64
    );
    #[cfg(target_pointer_width = "32")]
    assert_eq!(WIN32_HKEY_CURRENT_USER_BITS as u32, 0x8000_0001u32);
}

#[test]
fn windows_wininet_proxy_parser_handles_uppercase_socks_and_equals_in_url_credentials() {
    let uppercase_socks = parse_windows_wininet_proxy_config("SOCKS://127.0.0.1:1080", None)
        .expect("parse uppercase SOCKS:// single proxy");
    assert_eq!(
        uppercase_socks.socks.as_deref(),
        Some("socks5h://127.0.0.1:1080")
    );
    assert_eq!(uppercase_socks.http, None);
    assert_eq!(uppercase_socks.https, None);

    let keyed_uppercase_socks =
        parse_windows_wininet_proxy_config("socks=SOCKS://127.0.0.1:1080", None)
            .expect("parse per-scheme uppercase SOCKS:// proxy");
    assert_eq!(
        keyed_uppercase_socks.socks.as_deref(),
        Some("socks5h://127.0.0.1:1080")
    );

    let single_url_with_eq =
        parse_windows_wininet_proxy_config("http://user:pa=ss@proxy.example:8080", None)
            .expect("parse single proxy URL containing '=' in credentials");
    assert_eq!(
        single_url_with_eq.http.as_deref(),
        Some("http://user:pa%3Dss@proxy.example:8080/")
    );
    assert_eq!(
        single_url_with_eq.https.as_deref(),
        Some("http://user:pa%3Dss@proxy.example:8080/")
    );

    let socks_url_with_eq =
        parse_windows_wininet_proxy_config("socks5h://user:tok==@proxy.example:1080", None)
            .expect("parse single SOCKS5H proxy URL containing '==' in credentials");
    assert_eq!(
        socks_url_with_eq.socks.as_deref(),
        Some("socks5h://user:tok%3D%3D@proxy.example:1080")
    );

    let per_scheme_with_eq =
        parse_windows_wininet_proxy_config("https=http://user:pa=ss@proxy.example:8443", None)
            .expect("parse per-scheme proxy URL containing '=' in credentials");
    assert_eq!(
        per_scheme_with_eq.https.as_deref(),
        Some("http://user:pa%3Dss@proxy.example:8443/")
    );
    assert_eq!(per_scheme_with_eq.http, None);

    // Non-ASCII input before `:` must never panic during case-insensitive `socks://` prefix check.
    assert_eq!(
        parse_windows_wininet_proxy_config("€€€://bad.example:1080", None),
        None
    );
}

#[test]
fn macos_scutil_proxy_parser_handles_single_line_empty_exceptions_list() {
    for empty_array in ["<array> { }", "<array> {}"] {
        let scutil_output = format!(
            r#"
<dictionary> {{
  ExceptionsList : {empty_array}
  HTTPSEnable : 1
  HTTPSProxy : 127.0.0.1
  HTTPSPort : 8443
  SOCKSEnable : 1
  SOCKSProxy : 127.0.0.1
  SOCKSPort : 1080
}}
"#
        );
        let parsed = parse_macos_scutil_proxy_output(&scutil_output)
            .expect("single-line empty ExceptionsList must not swallow subsequent entries");
        assert_eq!(parsed.https.as_deref(), Some("http://127.0.0.1:8443/"));
        assert_eq!(parsed.socks.as_deref(), Some("socks5h://127.0.0.1:1080"));
        assert_eq!(
            active_env_or_explicit_proxy_for_endpoint_with_os(
                Some("https://s3.s3nomi.net"),
                |_| None,
                Some(&parsed),
            )
            .as_deref(),
            Some("http://127.0.0.1:8443/")
        );
    }
}

#[test]
fn nonblocking_proxy_lookup_reads_cached_os_proxy_without_blocking_on_write_lock_or_miss() {
    use crate::api::client::{ConnectionConfig, S3nomiSession};
    use crate::s3_utils::privacy_proxy_read_for_endpoint_nonblocking;
    use std::time::Instant;

    let _env_guard = ProxyEnvGuard::acquire_cleared();
    let mut cfg = ConnectionConfig::default_config();
    cfg.endpoint = "https://s3.s3nomi.net".to_string();
    let session = S3nomiSession::new(cfg);

    // Cold/empty cache returns false without blocking or spawning OS probes.
    assert!(
        !effective_proxy_suppresses_direct_udp_for_endpoint_nonblocking(Some(
            "https://s3.s3nomi.net"
        ))
    );
    assert!(!privacy_proxy_read_for_endpoint_nonblocking(Some(
        "https://s3.s3nomi.net"
    )));
    assert!(!session.privacy_proxy_read());

    // Stale (expired > 5s) cached OS proxy snapshot is still returned non-blockingly.
    let stale_time = Instant::now()
        .checked_sub(Duration::from_secs(60))
        .unwrap_or_else(Instant::now);
    let os_cfg = parse_windows_wininet_proxy_config("127.0.0.1:7890", None).expect("os cfg");
    *os_proxy_cache().write().unwrap_or_else(|e| e.into_inner()) = Some((stale_time, Some(os_cfg)));
    assert!(
        effective_proxy_suppresses_direct_udp_for_endpoint_nonblocking(Some(
            "https://s3.s3nomi.net"
        ))
    );
    assert!(privacy_proxy_read_for_endpoint_nonblocking(Some(
        "https://s3.s3nomi.net"
    )));
    assert!(session.privacy_proxy_read());
    // Loopback still bypasses the cached OS proxy snapshot.
    assert!(
        !effective_proxy_suppresses_direct_udp_for_endpoint_nonblocking(Some(
            "http://127.0.0.1:9120"
        ))
    );

    // When the OS proxy cache is write-locked, non-blocking lookup returns None immediately.
    let write_guard = os_proxy_cache().write().unwrap_or_else(|e| e.into_inner());
    assert_eq!(cached_os_system_proxy_nonblocking(), None);
    assert!(
        !effective_proxy_suppresses_direct_udp_for_endpoint_nonblocking(Some(
            "https://s3.s3nomi.net"
        ))
    );
    drop(write_guard);
}

#[cfg(unix)]
#[test]
fn command_stdout_with_timeout_captures_output_rejects_failure_and_kills_hung_child() {
    use std::process::Command;
    use std::time::Instant;

    let mut ok_cmd = Command::new("sh");
    ok_cmd.args(["-c", "printf 'proxy-ok'"]);
    assert_eq!(
        run_command_stdout_with_timeout(&mut ok_cmd, Duration::from_secs(2)).as_deref(),
        Some("proxy-ok")
    );

    let mut fail_cmd = Command::new("sh");
    fail_cmd.args(["-c", "printf 'ignored'; exit 1"]);
    assert_eq!(
        run_command_stdout_with_timeout(&mut fail_cmd, Duration::from_secs(2)),
        None
    );

    let started = Instant::now();
    let mut hung_cmd = Command::new("sh");
    hung_cmd.args(["-c", "sleep 5"]);
    assert_eq!(
        run_command_stdout_with_timeout(&mut hung_cmd, Duration::from_millis(120)),
        None
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timed-out child must be killed promptly, took {:?}",
        started.elapsed()
    );
}

#[test]
fn test_s3_client_enforces_policy_none_on_302_found_and_propagates_init_error() {
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    // 1. 302 Found must NEVER be followed (`Policy::none()`)
    let target_srv = TestS3Server::start();
    let target_loc = format!("{}/redirected", target_srv.endpoint());
    let redir_srv = TestS3Server::from_responses([
        MockHttpResponse::status(302).with_header("Location", target_loc),
        MockHttpResponse::status(302)
            .with_header("Location", "http://169.254.169.254/latest/meta-data/"),
    ]);

    let redir_cli = S3HttpClient::new(redir_srv.endpoint(), "ak".into(), "sk".into());
    let err = redir_cli
        .list_buckets_with_quota()
        .expect_err("302 Found on ListBuckets must not be followed");
    assert!(
        err.message.contains("302"),
        "expected unfollowed 302 status error, got: {err}"
    );
    let (metrics_status, _) = redir_cli
        .fetch_metrics(None)
        .expect("fetch_metrics must return raw 302 status without following redirect");
    assert_eq!(metrics_status, 302);
    assert_eq!(
        target_srv.raw_accepted_connections(),
        0,
        "redirect target must receive 0 connections"
    );

    // 2. Fallible client initialization error must propagate instead of falling back to ReqwestClient::default()
    let mut broken_cli = S3HttpClient::new(target_srv.endpoint(), "ak".into(), "sk".into());
    broken_cli.client = Err(S3nomiError::internal("simulated tls init failure"));

    for res in [
        broken_cli.list_buckets().err(),
        broken_cli.fetch_metrics(None).err(),
        broken_cli
            .put_object_advanced("b", "k", bytes::Bytes::from_static(b"x"), false)
            .err(),
        broken_cli.get_object("b", "k").err(),
        broken_cli.abort_multipart_upload("b", "k", "uid").err(),
    ] {
        let e = res.expect("broken shared client must fail cleanly");
        assert!(
            e.message.contains("simulated tls init failure"),
            "unexpected error: {e}"
        );
    }
    assert_eq!(target_srv.raw_accepted_connections(), 0);
}

#[test]
fn test_wasm32_response_ceilings_leave_headroom_in_256_mib_shared_wasm_heap() {
    // `tool/build_web_wasm.sh` hard-caps the shared `WebAssembly.Memory` at 4096 pages.
    const SHARED_WASM_MEMORY_BYTES: u64 = 268_435_456;
    const ARGON2ID_KDF_ARENA_BYTES: u64 = 64 << 20;

    assert_eq!(MAX_WASM_CONTROL_PLANE_BODY_BYTES, 64 << 20);
    assert_eq!(MAX_WASM_BUFFERED_OBJECT_BYTES, 64 << 20);
    const _: () = assert!(MAX_WASM_CONTROL_PLANE_BODY_BYTES < MAX_CONTROL_PLANE_BODY_BYTES);
    const _: () = assert!(MAX_WASM_BUFFERED_OBJECT_BYTES < MAX_OBJECT_BYTES);

    // One buffered object + one control-plane body + the Argon2id arena must still leave
    // headroom inside the hard-capped shared heap for FRB workers and 8 MiB transfer frames.
    let worst_case = MAX_WASM_BUFFERED_OBJECT_BYTES
        + MAX_WASM_CONTROL_PLANE_BODY_BYTES
        + ARGON2ID_KDF_ARENA_BYTES;
    assert!(
        worst_case < SHARED_WASM_MEMORY_BYTES,
        "wasm32 ceilings must leave shared-heap headroom (worst case {worst_case})"
    );
    // The native ceilings each equal or exceed the entire shared WASM heap (`32.1` root cause).
    const _: () = assert!(MAX_CONTROL_PLANE_BODY_BYTES >= SHARED_WASM_MEMORY_BYTES);
    const _: () = assert!(MAX_OBJECT_BYTES > SHARED_WASM_MEMORY_BYTES);

    if cfg!(not(target_arch = "wasm32")) {
        assert_eq!(CONTROL_PLANE_BODY_LIMIT, MAX_CONTROL_PLANE_BODY_BYTES);
        assert_eq!(BUFFERED_OBJECT_LIMIT, MAX_OBJECT_BYTES);
    } else {
        assert_eq!(CONTROL_PLANE_BODY_LIMIT, MAX_WASM_CONTROL_PLANE_BODY_BYTES);
        assert_eq!(BUFFERED_OBJECT_LIMIT, MAX_WASM_BUFFERED_OBJECT_BYTES);
    }
}

#[test]
fn test_fold_bucket_manifest_streams_multi_megabyte_versioned_manifest_in_bounded_windows() {
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    // Simulate weeks of versioned uploads: a >4 MiB manifest (64x the 64 KiB streaming window)
    // with historical (`is_latest: false`) versions and multi-KiB nested `datamap_json` chunk
    // trees skipped via `serde::de::IgnoredAny` (`31.1`), consumed by the 60 s datamap polling
    // fold path in bounded read windows with zero full-body buffering (`32.1`).
    let big_chunk_hex = "0123456789abcdef".repeat(2048); // 32 KiB hex per entry
    let mut json = String::with_capacity(8 * 1024 * 1024);
    json.push('[');
    for idx in 0..128usize {
        if idx > 0 {
            json.push(',');
        }
        json.push_str(&format!(
            r#"{{"key":"item-{idx:04}.bin","size":8192,"etag":"\"etag-{idx}\"","datamap":"autonomi://dm-{idx}","datamap_json":{{"version":3,"chunks":[{{"index":0,"address":"{big_chunk_hex}","meta":{{"nested":[1,2,3,true,null]}}}}]}},"batch_offset":0,"file_length":8192,"is_latest":{}}}"#,
            if idx % 2 == 0 { "true" } else { "false" }
        ));
    }
    json.push(']');
    assert!(
        json.len() > 4 * 1024 * 1024,
        "manifest must exceed 4 MiB, got {} bytes",
        json.len()
    );

    let srv = TestS3Server::from_responses([MockHttpResponse::status(200).with_json(json)]);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let folded = client
        .fold_bucket_manifest(
            "active-bucket",
            Vec::<ManifestEntry>::new,
            |state, entry| {
                state.push(entry);
            },
        )
        .expect("fold_bucket_manifest must stream the multi-MiB versioned manifest");
    assert_eq!(folded.len(), 128);
    assert_eq!(folded[0].key, "item-0000.bin");
    assert_eq!(folded[127].key, "item-0127.bin");
    assert_eq!(folded[0].is_latest, Some(true));
    assert_eq!(folded[1].is_latest, Some(false));
    assert_eq!(
        srv.request_count(),
        1,
        "streamed manifest fold must consume exactly one request"
    );
}

#[test]
fn test_declared_length_above_target_ceilings_fail_fast_with_object_too_large_for_buffer() {
    use crate::errors::S3nomiErrorCode;
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    // `wasm32`: 32 MiB / 64 MiB ceilings; native: 256 MiB / 1 GiB. Oversized declared
    // `Content-Length` must fail permanently with `ObjectTooLargeForBuffer` *before* any body
    // allocation, so a huge manifest/object can never reach the WASM allocator (`32.1`).
    let srv = TestS3Server::from_responses([
        MockHttpResponse::status(200).with_declared_content_length(CONTROL_PLANE_BODY_LIMIT + 1),
        MockHttpResponse::status(200).with_declared_content_length(BUFFERED_OBJECT_LIMIT + 1),
    ]);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let manifest_err = client
        .fold_bucket_manifest("b1", || (), |_: &mut (), _: ManifestEntry| {})
        .expect_err("declared manifest length above CONTROL_PLANE_BODY_LIMIT must fail");
    assert_eq!(
        manifest_err.code,
        S3nomiErrorCode::ObjectTooLargeForBuffer,
        "oversized manifest fold must fail cleanly, got: {manifest_err}"
    );

    let object_err = client.get_object("b1", "big.bin").unwrap_err();
    assert_eq!(
        object_err.code,
        S3nomiErrorCode::ObjectTooLargeForBuffer,
        "oversized buffered GET must fail cleanly, got: {object_err}"
    );

    assert_eq!(
        srv.request_count(),
        2,
        "ObjectTooLargeForBuffer must fail permanently without retry on both paths"
    );
}

#[test]
fn test_wire_completeness_checkable_only_for_identity_encoding() {
    use crate::s3_client::retry::wire_completeness_checkable;
    use http::header::{HeaderMap, HeaderName, HeaderValue};

    // Wire-vs-decoded sign-trichotomy (`32.1`): the lower-bound `D < M` completeness guard is
    // only sound when the transport does NOT transparently decompress the body.
    let headers = |v: &str| {
        let mut m = HeaderMap::new();
        m.insert(
            HeaderName::from_static("content-encoding"),
            HeaderValue::from_str(v).unwrap(),
        );
        m
    };
    assert!(wire_completeness_checkable(&HeaderMap::new()));
    assert!(wire_completeness_checkable(&headers("identity")));
    assert!(wire_completeness_checkable(&headers(" IDENTITY ")));
    assert!(wire_completeness_checkable(&headers("")));

    // Target-aware (`32.1`): native `reqwest` is compiled with `default-features = false`
    // (NO gzip/brotli/zstd decompression) and yields RAW wire bytes, so `D == M` even under a
    // non-identity `Content-Encoding` — skipping the `D < M` guard there would be a
    // truncation-bypass security regression. Only `wasm32` (browser XHR) transparently
    // decompresses, where the guard is unsound and must be disabled.
    #[cfg(not(target_arch = "wasm32"))]
    {
        assert!(wire_completeness_checkable(&headers("gzip")));
        assert!(wire_completeness_checkable(&headers("GZIP")));
        assert!(wire_completeness_checkable(&headers("br")));
        assert!(wire_completeness_checkable(&headers("zstd")));
        assert!(wire_completeness_checkable(&headers("gzip, identity")));
    }
    #[cfg(target_arch = "wasm32")]
    {
        assert!(!wire_completeness_checkable(&headers("gzip")));
        assert!(!wire_completeness_checkable(&headers("GZIP")));
        assert!(!wire_completeness_checkable(&headers("br")));
        assert!(!wire_completeness_checkable(&headers("zstd")));
        assert!(!wire_completeness_checkable(&headers("gzip, identity")));
    }
}

/// Minimal IEEE CRC-32 (reflected) for building a hermetic gzip member in tests.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Wraps `plain` in a valid gzip member using an uncompressed (stored) DEFLATE block, so the
/// compressed wire size is strictly LARGER than the decoded payload — the exact `D < M` regime
/// a tiny gzip response produces in a transparently-decompressing transport (`32.1`).
fn gzip_stored(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len() + 21);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
    out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    out.extend_from_slice(&(plain.len() as u16).to_le_bytes());
    out.extend_from_slice(&(!(plain.len() as u16)).to_le_bytes());
    out.extend_from_slice(plain);
    out.extend_from_slice(&crc32_ieee(plain).to_le_bytes());
    out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    out
}

#[test]
fn test_content_encoded_body_smaller_than_wire_length_is_not_false_truncation() {
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    // Wire-vs-decoded sign-trichotomy (`32.1`): under a non-identity `Content-Encoding`
    // (gzip / br / zstd) the transport transparently decompresses, so the decoded body `D`
    // legitimately differs from the wire `Content-Length` `M` in BOTH directions. A tiny gzip
    // payload whose framing overhead makes `D < M` is a COMPLETE response and must never be
    // falsely rejected as `StreamInterrupted` by the lower-bound completeness check — on both
    // the buffered (`read_bounded_body_checked`) and the streaming JSON
    // (`stream_bounded_json_checked` / `fold_bucket_manifest`) path.
    let plain = vec![0x5au8; 10];
    let wire = gzip_stored(&plain);
    assert!(
        wire.len() > plain.len(),
        "stored-block gzip must be larger than the 10-byte payload (D < M regime), got {}",
        wire.len()
    );
    let manifest_plain =
        br#"[{"key":"gz.bin","size":10,"etag":"\"e1\"","is_latest":true}]"#.to_vec();
    let manifest_wire = gzip_stored(&manifest_plain);

    let srv = TestS3Server::from_responses([
        MockHttpResponse::status(200)
            .with_header("content-encoding", "gzip")
            .with_declared_content_length(wire.len() as u64)
            .with_body(wire.clone()),
        MockHttpResponse::status(200)
            .with_header("content-encoding", "gzip")
            .with_declared_content_length(manifest_wire.len() as u64)
            .with_body(manifest_wire.clone()),
        MockHttpResponse::status(200)
            .with_header("content-encoding", "identity")
            .with_declared_content_length(100)
            .with_body(vec![0x5au8; 80]),
        MockHttpResponse::status(200)
            .with_header("content-encoding", "identity")
            .with_declared_content_length(100)
            .with_body(vec![0x5au8; 80]),
        MockHttpResponse::status(200)
            .with_header("content-encoding", "identity")
            .with_declared_content_length(100)
            .with_body(vec![0x5au8; 80]),
        MockHttpResponse::status(200)
            .with_header("content-encoding", "identity")
            .with_declared_content_length(100)
            .with_body(vec![0x5au8; 80]),
    ]);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    // Whether or not the local HTTP stack decompresses gzip, a complete gzip member with
    // `D < M` decoded length must succeed in exactly one attempt (no false truncation retry).
    let got = client
        .get_object("b1", "small_gz.bin")
        .expect("complete gzip body with decoded length below wire Content-Length must NOT be a false truncation");
    assert!(
        got == plain || got == wire,
        "body must be the intact decoded or raw payload"
    );

    let folded = client.fold_bucket_manifest("b1", Vec::<ManifestEntry>::new, |state, entry| {
        state.push(entry);
    });
    // On a transparently-decompressing transport (`wasm32` browser XHR) the parser sees the
    // decoded JSON and folding succeeds. On native, `reqwest` is compiled with
    // `default-features = false` (NO gzip/brotli/zstd) and yields the raw gzip wire bytes, so
    // the JSON parse fails with `Internal` — the invariant under test is that the `D < M`
    // lower-bound guard NEVER fires as a false `StreamInterrupted` truncation in either regime.
    match folded {
        Ok(folded) => {
            assert_eq!(folded.len(), 1);
            assert_eq!(folded[0].key, "gz.bin");
        }
        Err(err) => {
            use crate::errors::S3nomiErrorCode;
            assert_ne!(
                err.code,
                S3nomiErrorCode::StreamInterrupted,
                "complete gzip manifest with decoded length below wire Content-Length must NOT \
                 be a false truncation: {err}"
            );
            assert_eq!(err.code, S3nomiErrorCode::Internal);
        }
    }

    // `Content-Encoding: identity` (and absent encoding) keeps the `D < M` truncation guard
    // fully active on the buffered path. Depending on the HTTP stack, an 80/100-byte body is
    // rejected either by the transport's own framing check ("Failed to read response body") or
    // by the lower-bound completeness guard ("Incomplete response body") — both classify as
    // `StreamInterrupted` (same contract as `test_s3_client_get_object_retries_and_rejects_truncated_body`).
    let err = client
        .get_object("b1", "identity_trunc.bin")
        .expect_err("identity body below wire Content-Length must still be rejected as truncated");
    assert_eq!(err.code, crate::errors::S3nomiErrorCode::StreamInterrupted);
    assert!(
        err.contains("Incomplete response body") || err.contains("Failed to read response body"),
        "Unexpected error message: {err}"
    );
}

/// `32.3` helper: drives a full `CreateMultipartUpload` + one `UploadPart` against `srv` and
/// returns the resulting `uploadId` so each indeterminate-commit test can script only the
/// `POST ?uploadId=` (and `HEAD`) behavior under test.
#[cfg(not(target_arch = "wasm32"))]
fn seed_one_part_multipart(srv: &crate::test_support::mock_s3::TestS3Server) -> String {
    use crate::test_support::mock_s3::TestS3Server;
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    let uid = client.create_multipart_upload("b1", "big.bin").unwrap();
    let etag = client
        .upload_part(
            "b1",
            "big.bin",
            &uid,
            1,
            bytes::Bytes::from_static(b"part-one"),
        )
        .unwrap();
    assert!(!etag.is_empty());
    // Sanity: the client used for the scripted `complete_multipart_upload` below is built
    // separately per test; `TestS3Server` records every request across clients.
    let _: &TestS3Server = srv;
    uid
}

#[cfg(not(target_arch = "wasm32"))]
fn delete_upload_requests(srv: &crate::test_support::mock_s3::TestS3Server) -> Vec<String> {
    srv.recorded_requests()
        .into_iter()
        .filter(|r| r.method == "DELETE" && r.has_query_flag("uploadId"))
        .map(|r| r.request_line())
        .collect()
}

#[test]
fn test_complete_multipart_upload_504_reconciles_committed_object_without_abort() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    // Gateway already materialized (committed) the assembled object when the intermediate
    // proxy returned `504 Gateway Time-out`: `complete_multipart_upload` MUST reconcile via
    // `HeadObject` and report success with ZERO `DELETE ?uploadId=` requests (`32.3`).
    let materialized = std::sync::atomic::AtomicBool::new(false);
    let srv = TestS3Server::with_hook(move |req, store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            if !materialized.swap(true, std::sync::atomic::Ordering::SeqCst) {
                if let Some(sess) = req
                    .query_param("uploadId")
                    .and_then(|uid| store.multipart_uploads.remove(uid))
                {
                    store.materialize_multipart_session(sess, "autonomi://recon-dm");
                }
            }
            return HookAction::Respond(
                MockHttpResponse::status(504).with_text("<html>504 Gateway Time-out</html>"),
            );
        }
        HookAction::Delegate
    });
    let uid = seed_one_part_multipart(&srv);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let res = client
        .complete_multipart_upload(
            "b1",
            "big.bin",
            &uid,
            &[(1, "part-etag-1".to_string())],
            true,
            8,
        )
        .expect("504 with materialized object must reconcile to Ok via HeadObject");
    assert_eq!(res.key, "big.bin");
    assert_eq!(res.data_map, "autonomi://recon-dm");
    assert_eq!(res.file_length, 8);
    assert!(!res.etag.is_empty());
    assert!(
        delete_upload_requests(&srv).is_empty(),
        "reconciled commit must NEVER issue DELETE ?uploadId="
    );
}

#[test]
fn test_complete_multipart_upload_502_head_404_marks_indeterminate_and_suppresses_abort() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    // `502 Bad Gateway` and the object is NOT yet visible to `HEAD` (404): the verdict stays
    // INDETERMINATE — the error must carry the indeterminate-commit marker so transfer-engine
    // callers suppress `AbortMultipartUpload` (`32.3`).
    let srv = TestS3Server::with_hook(move |req, _store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            return HookAction::Respond(
                MockHttpResponse::status(502).with_text("<html>502 Bad Gateway</html>"),
            );
        }
        HookAction::Delegate
    });
    let uid = seed_one_part_multipart(&srv);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let err = client
        .complete_multipart_upload(
            "b1",
            "big.bin",
            &uid,
            &[(1, "part-etag-1".to_string())],
            true,
            8,
        )
        .expect_err("502 with HEAD 404 must fail (verdict unknown)");
    assert!(
        S3HttpClient::is_indeterminate_commit_error(&err),
        "502 + HEAD 404 must be marked indeterminate: {err}"
    );
    assert!(delete_upload_requests(&srv).is_empty());
}

#[test]
fn test_complete_multipart_upload_504_size_mismatch_marks_indeterminate() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    // Object exists but its wire size does NOT match `total_wire_bytes`: reconciliation must
    // NOT accept it (could be a stale prior object) and the error stays indeterminate-marked.
    let srv = TestS3Server::with_hook(move |req, store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            if store.get_object("b1", "big.bin").is_none() {
                store.put_object("b1", "big.bin", vec![0u8; 999], "autonomi://stale");
            }
            return HookAction::Respond(MockHttpResponse::status(504));
        }
        HookAction::Delegate
    });
    let uid = seed_one_part_multipart(&srv);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let err = client
        .complete_multipart_upload(
            "b1",
            "big.bin",
            &uid,
            &[(1, "part-etag-1".to_string())],
            true,
            8,
        )
        .expect_err("size-mismatched HEAD must not reconcile");
    assert!(
        S3HttpClient::is_indeterminate_commit_error(&err),
        "size mismatch after 504 must stay indeterminate: {err}"
    );
    assert!(delete_upload_requests(&srv).is_empty());
}

#[test]
fn test_complete_multipart_upload_504_stale_same_size_object_is_not_accepted() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    // THE `32.3` identity-proof regression: a STALE prior object at the same key with the
    // EXACT SAME wire size (routine re-upload of an edited same-length file). Size alone is
    // ambiguous — reconciliation MUST verify the composite multipart ETag derived from THIS
    // write's part ETags, reject the stale object, keep the verdict indeterminate, and never
    // issue `DELETE ?uploadId=` (`32.3`).
    let srv = TestS3Server::with_hook(move |req, store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            if store.get_object("b1", "big.bin").is_none() {
                // 8 bytes, same size as `total_wire_bytes`, but a DIFFERENT composite identity.
                store.put_object("b1", "big.bin", vec![0xABu8; 8], "autonomi://stale-v1");
            }
            return HookAction::Respond(MockHttpResponse::status(504));
        }
        HookAction::Delegate
    });
    let uid = seed_one_part_multipart(&srv);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let err = client
        .complete_multipart_upload(
            "b1",
            "big.bin",
            &uid,
            &[(1, "part-etag-1".to_string())],
            true,
            8,
        )
        .expect_err("stale same-size object must NOT be reconciled as this write");
    assert!(
        S3HttpClient::is_indeterminate_commit_error(&err),
        "stale same-size object must stay indeterminate: {err}"
    );
    assert!(delete_upload_requests(&srv).is_empty());
    // The stale object must remain untouched (no false Ok, no destructive abort).
    let stale_present = srv.with_store(|s| s.get_object("b1", "big.bin").is_some());
    assert!(stale_present, "stale object must remain at the key");
}

#[test]
fn test_complete_multipart_upload_deterministic_4xx_is_not_indeterminate() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    // A deterministic `400 InvalidPart` rejection is a DEFINITIVE failure: it must NOT carry
    // the indeterminate marker so callers still abort immediately and free the parts (`32.3`).
    let srv = TestS3Server::with_hook(move |req, _store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            return HookAction::Respond(MockHttpResponse::s3_error(
                400,
                "InvalidPart",
                "One or more uploaded parts could not be verified",
            ));
        }
        HookAction::Delegate
    });
    let uid = seed_one_part_multipart(&srv);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let err = client
        .complete_multipart_upload(
            "b1",
            "big.bin",
            &uid,
            &[(1, "bogus-etag".to_string())],
            true,
            8,
        )
        .expect_err("InvalidPart must fail");
    assert!(
        !S3HttpClient::is_indeterminate_commit_error(&err),
        "deterministic 400 InvalidPart must NOT be indeterminate: {err}"
    );
}

#[test]
fn test_complete_multipart_upload_post_dispatch_socket_drop_reconciles_without_abort() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    // Socket dropped AFTER the `POST ?uploadId=` bytes were dispatched (transport error, not a
    // connect failure): equally INDETERMINATE. With the object materialized on the gateway,
    // the client must reconcile to `Ok` after exhausting transport retries, with zero aborts.
    let materialized = std::sync::atomic::AtomicBool::new(false);
    let srv = TestS3Server::with_hook(move |req, store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            if !materialized.swap(true, std::sync::atomic::Ordering::SeqCst) {
                if let Some(sess) = req
                    .query_param("uploadId")
                    .and_then(|uid| store.multipart_uploads.remove(uid))
                {
                    store.materialize_multipart_session(sess, "spooled");
                }
            }
            return HookAction::Respond(MockHttpResponse::close_immediately());
        }
        HookAction::Delegate
    });
    let uid = seed_one_part_multipart(&srv);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let res = client
        .complete_multipart_upload(
            "b1",
            "big.bin",
            &uid,
            &[(1, "part-etag-1".to_string())],
            false,
            8,
        )
        .expect("post-dispatch socket drop with materialized object must reconcile to Ok");
    assert_eq!(res.data_map, "spooled");
    assert_eq!(res.file_length, 8);
    assert!(
        delete_upload_requests(&srv).is_empty(),
        "reconciled commit must NEVER issue DELETE ?uploadId="
    );
}

/// `32.13`: `is_indeterminate_commit_status` must cover `408` and the Cloudflare family
/// (`520` unknown error, `522` connection timed out, `524` origin `100s` timeout) alongside
/// the classic `502`/`504`, while deterministic `4xx`/`5xx` stay definitive.
#[test]
fn test_is_indeterminate_commit_status_covers_408_and_cloudflare_family() {
    for status in [408u16, 502, 504, 520, 522, 524] {
        assert!(
            S3HttpClient::is_indeterminate_commit_status(status),
            "HTTP {status} must be an INDETERMINATE commit status"
        );
    }
    for status in [400u16, 401, 403, 404, 409, 412, 429, 500, 503, 501] {
        assert!(
            !S3HttpClient::is_indeterminate_commit_status(status),
            "HTTP {status} must NOT be an indeterminate commit status"
        );
    }
}

/// `32.10`, `32.13`: a NON-XML `RequestTimeTooSkewed` body over HTTP `400` (in addition to
/// `401`/`403`) must classify as `ClockSkewed` so the actionable localized guidance surfaces;
/// a plain non-XML `400` stays `Internal`.
#[test]
fn test_classify_non_xml_request_time_too_skewed_includes_http_400() {
    use crate::errors::S3nomiErrorCode;

    for status in [400u16, 401, 403] {
        let err = S3HttpClient::classify_s3_http_error(
            "S3 Test",
            http::StatusCode::from_u16(status).unwrap(),
            "RequestTimeTooSkewed: clock offset exceeds tolerance",
        );
        assert_eq!(
            err.code,
            S3nomiErrorCode::ClockSkewed,
            "non-XML RequestTimeTooSkewed over HTTP {status} must classify as ClockSkewed"
        );
    }

    let plain_400 = S3HttpClient::classify_s3_http_error(
        "S3 Test",
        http::StatusCode::BAD_REQUEST,
        "Bad Request: malformed body",
    );
    assert_eq!(plain_400.code, S3nomiErrorCode::Internal);
}

/// `32.13` root cause (b): `200 OK` headers arrive for the `POST ?uploadId=`, then the XML
/// body read drops mid-stream (declared `Content-Length` larger than the delivered body). The
/// retry lands on `404 NoSuchUpload` (the gateway already consumed the upload and committed).
/// Because response-header receipt marks `post_dispatched`, the client MUST reconcile via
/// `HeadObject` (composite-ETag proof) and report `Ok` with ZERO `DELETE ?uploadId=` aborts.
#[test]
fn test_complete_multipart_upload_200_truncated_body_then_404_reconciles_without_abort() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};
    use std::sync::atomic::Ordering;

    let first_attempt = std::sync::atomic::AtomicBool::new(true);
    let srv = TestS3Server::with_hook(move |req, store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            if first_attempt.swap(false, Ordering::SeqCst) {
                // Gateway consumed + committed the upload, then the proxy truncated the 200 XML body.
                if let Some(sess) = req
                    .query_param("uploadId")
                    .and_then(|uid| store.multipart_uploads.remove(uid))
                {
                    store.materialize_multipart_session(sess, "autonomi://trunc-recon");
                }
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_xml("<CompleteMultipartUploadResult><ETag>\"deadbeef\"</ETag></CompleteMultipartUploadResult>")
                        .with_declared_content_length(4096),
                );
            }
            // Second attempt: upload already consumed -> deterministic 404 NoSuchUpload.
            return HookAction::Respond(MockHttpResponse::s3_error(
                404,
                "NoSuchUpload",
                "Upload ID not found",
            ));
        }
        HookAction::Delegate
    });
    let uid = seed_one_part_multipart(&srv);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let res = client
        .complete_multipart_upload(
            "b1",
            "big.bin",
            &uid,
            &[(1, "part-etag-1".to_string())],
            true,
            8,
        )
        .expect("post-dispatch 404 NoSuchUpload after truncated 200 body must reconcile to Ok");
    assert_eq!(res.key, "big.bin");
    assert_eq!(res.data_map, "autonomi://trunc-recon");
    assert_eq!(res.file_length, 8);
    assert!(
        delete_upload_requests(&srv).is_empty(),
        "reconciled post-dispatch commit must NEVER issue DELETE ?uploadId=: {:?}",
        delete_upload_requests(&srv)
    );
}

/// `32.13`: Cloudflare `524` (origin `100s` timeout) during `CompleteMultipartUpload` with the
/// object already materialized must reconcile to `Ok` exactly like `502`/`504` (`32.3`).
#[test]
fn test_complete_multipart_upload_524_reconciles_committed_object_without_abort() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};
    use std::sync::atomic::{AtomicBool, Ordering};

    let materialized = AtomicBool::new(false);
    let srv = TestS3Server::with_hook(move |req, store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            if !materialized.swap(true, Ordering::SeqCst) {
                if let Some(sess) = req
                    .query_param("uploadId")
                    .and_then(|uid| store.multipart_uploads.remove(uid))
                {
                    store.materialize_multipart_session(sess, "autonomi://cf524");
                }
            }
            return HookAction::Respond(
                MockHttpResponse::status(524).with_text("<html>100014 A Timeout Occurred</html>"),
            );
        }
        HookAction::Delegate
    });
    let uid = seed_one_part_multipart(&srv);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let res = client
        .complete_multipart_upload(
            "b1",
            "big.bin",
            &uid,
            &[(1, "part-etag-1".to_string())],
            true,
            8,
        )
        .expect("524 with materialized object must reconcile to Ok via HeadObject");
    assert_eq!(res.data_map, "autonomi://cf524");
    assert!(delete_upload_requests(&srv).is_empty());
}

/// `32.14` (`E-5`): `.s3nomi-vault-canary.v3` is an internal sentinel filtered out of
/// visible listings and MUST NOT consume one of the caller's `max_records` slots; a bucket
/// with `1` canary + `3` user objects under `max_records = Some(3)` must return all `3`
/// user objects with `capped == false`.
#[test]
fn test_list_objects_paged_capped_excludes_vault_canary_from_record_cap() {
    use crate::s3_utils::is_vault_canary_key;
    use crate::test_support::mock_s3::TestS3Server;

    const CANARY_KEY: &str = ".s3nomi-vault-canary.v3";
    assert!(is_vault_canary_key(CANARY_KEY));

    let srv = TestS3Server::start();
    srv.with_store(|store| {
        store.buckets.insert("b1".to_string());
        store.put_object("b1", CANARY_KEY, vec![0u8; 48], "spooled");
        for k in ["u1.bin", "u2.bin", "u3.bin"] {
            store.put_object("b1", k, vec![1, 2, 3], "autonomi://dm");
        }
    });
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    let mut visible_keys = Vec::new();
    let capped = client
        .list_objects_paged_capped("b1", "", Some(3), |page| {
            visible_keys.extend(
                page.into_iter()
                    .filter(|o| !is_vault_canary_key(&o.key))
                    .map(|o| o.key),
            );
            Ok(())
        })
        .expect("paged list should succeed");
    assert!(
        !capped,
        "internal vault canary must not trigger a false ingest-cap latch at exact limit"
    );
    assert_eq!(visible_keys, vec!["u1.bin", "u2.bin", "u3.bin"]);
}

/// `32.13` (`Bug #8`): if Attempt 1 fails with a post-dispatch socket drop (`post_dispatched = true`)
/// and Attempt 2 receives a DEFINITIVE non-`404`, non-indeterminate rejection (`400 InvalidPart`),
/// `complete_multipart_upload` must NOT wrap the failure as `[indeterminate-commit]`, allowing
/// `MultipartAbortGuard` to issue `DELETE ?uploadId=` and free `.part` spool space.
#[test]
fn test_complete_multipart_upload_post_dispatch_drop_then_400_invalid_part_is_not_indeterminate() {
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};
    use std::sync::atomic::{AtomicBool, Ordering};

    let first_attempt = AtomicBool::new(true);
    let srv = TestS3Server::with_hook(move |req, _store| {
        if req.method == "POST" && req.query_param("uploadId").is_some() {
            if first_attempt.swap(false, Ordering::SeqCst) {
                return HookAction::Respond(MockHttpResponse::close_immediately());
            }
            return HookAction::Respond(MockHttpResponse::s3_error(
                400,
                "InvalidPart",
                "Part ETag mismatch",
            ));
        }
        HookAction::Delegate
    });
    let uid = seed_one_part_multipart(&srv);
    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    let err = client
        .complete_multipart_upload(
            "b1",
            "big.bin",
            &uid,
            &[(1, "bad-etag".to_string())],
            true,
            8,
        )
        .expect_err("definitive 400 InvalidPart on retry must fail");
    assert!(
        !S3HttpClient::is_indeterminate_commit_error(&err),
        "definitive 400 InvalidPart on retry after socket drop must NOT be indeterminate: {err}"
    );
}

#[test]
fn test_manifest_cursor_pagination_prefix_filter_retry_isolation_and_cycle_guards() {
    use crate::errors::S3nomiErrorCode;
    use crate::test_support::mock_s3::{
        HookAction, MockHttpResponse, StoredMockObject, TestS3Server,
    };
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};

    // 1. Canonical RFC 3986 SigV4 query ordering across all options
    let query = S3HttpClient::build_manifest_query(
        &ManifestQueryOptions {
            prefix: Some("photos/2026 summer/".to_string()),
            versions: true,
            page_limit: Some(10_000),
            max_items: None,
        },
        Some("sn1:1000"),
        true,
    );
    assert_eq!(
        query,
        "cursor=sn1%3A1000&format=ndjson&limit=10000&prefix=photos%2F2026%20summer%2F&versions=true"
    );
    assert_eq!(
        S3HttpClient::build_manifest_query(&ManifestQueryOptions::default(), None, false),
        "versions=true"
    );

    // 2. > 2,500-item multi-page manifest with transient 503 SlowDown on page 2 (cursor=sn1:1000):
    //    must retry page 2 cleanly without duplicating page 1 items.
    let injected_page2_slowdown = AtomicBool::new(false);
    let srv = TestS3Server::with_hook(move |req, _store| {
        if req.method == "GET"
            && req.path == "/_s3nomi/manifest/big-bucket"
            && req.query_param("cursor") == Some("sn1%3A1000")
            && !injected_page2_slowdown.swap(true, Ordering::SeqCst)
        {
            return HookAction::Respond(MockHttpResponse::s3_error(
                503,
                "SlowDown",
                "Please reduce your request rate",
            ));
        }
        HookAction::Delegate
    });

    srv.with_store(|st| {
        st.buckets.insert("big-bucket".to_string());
        for i in 0..2_550usize {
            let key = if i < 1_800 {
                format!("docs/item_{i:04}.bin")
            } else {
                format!("photos/img_{i:04}.bin")
            };
            st.objects.insert(
                ("big-bucket".to_string(), key.clone()),
                StoredMockObject {
                    key: key.clone(),
                    bytes: vec![0xAB; 16],
                    etag: format!("etag-{i:04}"),
                    datamap: format!("autonomi://{{\"idx\":{i}}}"),
                    batch_offset: (i as u64) * 64,
                    file_length: 16,
                    standalone: false,
                    last_modified: "2026-12-01T00:00:00Z".to_string(),
                    version_id: Some(format!("v-{i}")),
                    is_latest: Some(true),
                    s3n_bind: None,
                    user_metadata: std::collections::BTreeMap::new(),
                },
            );
        }
    });

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    let all_entries = client
        .get_bucket_manifest("big-bucket")
        .expect("multi-page manifest (>2,500 items) should resolve across 3 pages");
    assert_eq!(all_entries.len(), 2_550);
    assert_eq!(all_entries[0].key, "docs/item_0000.bin");
    assert_eq!(all_entries[2_549].key, "photos/img_2549.bin");

    // `get_bucket_manifest_for_keys` resolves tail keys located on page 3 (`>= 2,000`).
    let mut wanted = HashSet::new();
    wanted.insert("docs/item_0005.bin".to_string());
    wanted.insert("photos/img_2548.bin".to_string());
    let matched = client
        .get_bucket_manifest_for_keys("big-bucket", &wanted)
        .expect("multi-page wanted keys lookup");
    assert_eq!(matched.len(), 2);
    assert_eq!(matched["photos/img_2548.bin"].batch_offset, 2_548 * 64);

    // `get_bucket_manifest_for_prefix` filters to `photos/` (`750` items) and respects `max_items`.
    let photos_all = client
        .get_bucket_manifest_for_prefix("big-bucket", "photos/", None)
        .expect("prefix manifest query");
    assert_eq!(photos_all.len(), 750);
    let photos_capped = client
        .get_bucket_manifest_for_prefix("big-bucket", "photos/", Some(25))
        .expect("capped prefix manifest query");
    assert_eq!(photos_capped.len(), 25);

    // 3. Cycle & missing-cursor guards fail closed
    let missing_cursor_srv = TestS3Server::from_responses([MockHttpResponse::status(200)
        .with_header("x-s3nomi-has-more", "true")
        .with_json(r#"[{"key":"a.bin","size":4,"etag":"e1","datamap":"dm"}]"#)]);
    let missing_client = S3HttpClient::new(missing_cursor_srv.endpoint(), "ak".into(), "sk".into());
    let missing_err = missing_client
        .get_bucket_manifest("b1")
        .expect_err("has-more=true without next-cursor must fail closed");
    assert_eq!(missing_err.code, S3nomiErrorCode::Internal);
    assert!(missing_err.message.contains("missing x-s3nomi-next-cursor"));

    let dup_cursor_srv = TestS3Server::from_responses([
        MockHttpResponse::status(200)
            .with_header("x-s3nomi-has-more", "true")
            .with_header("x-s3nomi-next-cursor", "sn1:1")
            .with_json(r#"[{"key":"a.bin","size":4,"etag":"e1","datamap":"dm"}]"#),
        MockHttpResponse::status(200)
            .with_header("x-s3nomi-has-more", "true")
            .with_header("x-s3nomi-next-cursor", "sn1:1")
            .with_json(r#"[{"key":"b.bin","size":4,"etag":"e2","datamap":"dm"}]"#),
    ]);
    let dup_client = S3HttpClient::new(dup_cursor_srv.endpoint(), "ak".into(), "sk".into());
    let dup_err = dup_client
        .get_bucket_manifest("b1")
        .expect_err("repeated pagination cursor must fail closed");
    assert_eq!(dup_err.code, S3nomiErrorCode::Internal);
    assert!(dup_err.message.contains("duplicate pagination cursor"));
}

#[test]
fn test_manifest_ndjson_streaming_rejects_array_and_midstream_error_fail_closed() {
    use crate::errors::S3nomiErrorCode;
    use crate::test_support::mock_s3::{MockHttpResponse, StoredMockObject, TestS3Server};

    // 1. Multi-page NDJSON streaming with nested `datamap_json` ignored cleanly
    let srv = TestS3Server::start();
    srv.with_store(|st| {
        st.buckets.insert("ndjson-bucket".to_string());
        st.manifest_page_size = Some(2);
        for i in 0..5usize {
            let key = format!("file_{i}.bin");
            st.objects.insert(
                ("ndjson-bucket".to_string(), key.clone()),
                StoredMockObject {
                    key,
                    bytes: vec![0x11; 32],
                    etag: format!("\"etag-{i}\""),
                    datamap: format!("autonomi://dm-{i}"),
                    batch_offset: i as u64,
                    file_length: 32,
                    standalone: false,
                    last_modified: "2026-12-01 12:00:00".to_string(),
                    version_id: None,
                    is_latest: Some(true),
                    s3n_bind: None,
                    user_metadata: std::collections::BTreeMap::new(),
                },
            );
        }
    });

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    let collected = client
        .fold_bucket_manifest_ndjson(
            "ndjson-bucket",
            &ManifestQueryOptions::default(),
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .expect("multi-page NDJSON manifest should succeed");
    assert_eq!(collected.len(), 5);
    assert_eq!(collected[0].etag, "etag-0");
    assert_eq!(collected[4].key, "file_4.bin");

    // 2. JSON-array `[...]` responses are rejected in strict NDJSON mode (45.3).
    let array_fallback_srv = TestS3Server::from_responses([MockHttpResponse::status(200)
        .with_json(
            r#"  [{"key":"legacy.bin","size":99,"etag":"\"e1\"","datamap":"dm-leg","datamap_json":{"chunks":[1,2,3]},"batch_offset":128,"file_length":99}]"#,
        )]);
    let fb_client = S3HttpClient::new(array_fallback_srv.endpoint(), "ak".into(), "sk".into());
    let array_err = fb_client
        .fold_bucket_manifest_ndjson(
            "b1",
            &ManifestQueryOptions::default(),
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .expect_err("JSON array response must be rejected by fold_bucket_manifest_ndjson");
    assert!(
        array_err.message.contains("NDJSON"),
        "unexpected error: {}",
        array_err.message
    );

    // 2b. NDJSON record missing mandatory `etag` fails closed (45.5).
    let missing_etag_srv = TestS3Server::from_responses([MockHttpResponse::status(200)
        .with_header("Content-Type", "application/x-ndjson")
        .with_body(r#"{"key":"no-etag.bin","size":10,"datamap":"dm-1"}"#)]);
    let me_client = S3HttpClient::new(missing_etag_srv.endpoint(), "ak".into(), "sk".into());
    let me_err = me_client
        .fold_bucket_manifest_ndjson(
            "b1",
            &ManifestQueryOptions::default(),
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .expect_err("NDJSON record missing mandatory etag must fail");
    assert!(
        me_err.message.contains("etag"),
        "unexpected error: {}",
        me_err.message
    );

    // 3. Trailing `s3nomi:stream-error` fails closed (`status: 403` -> AuthFailed without retry;
    //    `status: 500` -> StreamInterrupted after retry exhaustion)
    let auth_err_body = concat!(
        r#"{"key":"partial.bin","size":10,"etag":"e1","datamap":"dm-1"}"#,
        "\n",
        r#"{"type":"s3nomi:stream-error","status":403,"message":"Token expired mid-stream"}"#,
        "\n"
    );
    let auth_srv = TestS3Server::from_responses([MockHttpResponse::status(200)
        .with_header("Content-Type", "application/x-ndjson")
        .with_body(auth_err_body)]);
    let auth_client = S3HttpClient::new(auth_srv.endpoint(), "ak".into(), "sk".into());
    let auth_err = auth_client
        .fold_bucket_manifest_ndjson(
            "b1",
            &ManifestQueryOptions::default(),
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .expect_err("mid-stream 403 error marker must fail closed");
    assert_eq!(auth_err.code, S3nomiErrorCode::AuthFailed);
    assert_eq!(auth_srv.request_count(), 1);

    srv.with_store(|st| {
        st.manifest_ndjson_error = Some((500, "SQLite busy mid-scan".to_string()));
    });
    let stream_err = client
        .fold_bucket_manifest_ndjson(
            "ndjson-bucket",
            &ManifestQueryOptions::default(),
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .expect_err("mid-stream 500 error marker must fail closed");
    assert_eq!(stream_err.code, S3nomiErrorCode::StreamInterrupted);

    // 4. Explicit `s3nomi:item-error` mid-stream NDJSON error record (`status: 429` -> RateLimited;
    //    `status: 500` -> StreamInterrupted)
    let item_err_429_body = concat!(
        r#"{"key":"first.bin","size":10,"etag":"e1","datamap":"dm-1"}"#,
        "\n",
        r#"{"type":"s3nomi:item-error","status":429,"message":"Per-tenant rate limit exceeded"}"#,
        "\n"
    );
    let item_429_srv = TestS3Server::from_responses((0..4).map(|_| {
        MockHttpResponse::status(200)
            .with_header("Content-Type", "application/x-ndjson")
            .with_body(item_err_429_body)
    }));
    let item_429_client = S3HttpClient::new(item_429_srv.endpoint(), "ak".into(), "sk".into());
    let item_429_err = item_429_client
        .fold_bucket_manifest_ndjson(
            "b1",
            &ManifestQueryOptions::default(),
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .expect_err("mid-stream s3nomi:item-error 429 must fail closed");
    assert_eq!(item_429_err.code, S3nomiErrorCode::RateLimited);

    // 5. `get_bucket_manifest_for_prefix`: excludes `.s3nomi-vault-canary.v3`, skips uncommitted
    //    `""` / `"spooled"` items without consuming `max_items` slots, and does NOT double-count
    //    cross-page duplicate keys (`is_latest: None` on Page 1 upgraded by `is_latest: Some(true)` on Page 2).
    let prefix_cap_srv = TestS3Server::from_responses([
        MockHttpResponse::status(200)
            .with_header("x-s3nomi-has-more", "true")
            .with_header("x-s3nomi-next-cursor", "sn1:4")
            .with_json(
                r#"[
                    {"key":".s3nomi-vault-canary.v3","size":64,"etag":"ec","datamap":"dm-canary","is_latest":true},
                    {"key":"a_spooled.bin","size":10,"etag":"ea","datamap":"spooled","is_latest":true},
                    {"key":"b_empty.bin","size":10,"etag":"eb","datamap":"","is_latest":true},
                    {"key":"dup.bin","size":100,"etag":"ed1","datamap":"dm-dup-v1"}
                ]"#,
            ),
        MockHttpResponse::status(200)
            .with_header("x-s3nomi-has-more", "false")
            .with_json(
                r#"[
                    {"key":"dup.bin","size":100,"etag":"ed2","datamap":"dm-dup-v2","is_latest":true},
                    {"key":"second_committed.bin","size":200,"etag":"es","datamap":"dm-second","is_latest":true},
                    {"key":"third_committed.bin","size":300,"etag":"et","datamap":"dm-third","is_latest":true}
                ]"#,
            ),
    ]);
    let prefix_cap_client = S3HttpClient::new(prefix_cap_srv.endpoint(), "ak".into(), "sk".into());
    let capped_root = prefix_cap_client
        .get_bucket_manifest_for_prefix("b1", "", Some(2))
        .expect("prefix query with canary, spooled, and cross-page duplicate");
    assert_eq!(
        capped_root.len(),
        2,
        "neither canary, spooled entries, nor cross-page duplicate upgrade may steal a max_items slot"
    );
    assert!(!capped_root.contains_key(".s3nomi-vault-canary.v3"));
    assert_eq!(capped_root["dup.bin"].datamap, "autonomi://dm-dup-v2");
    assert_eq!(
        capped_root["second_committed.bin"].datamap,
        "autonomi://dm-second"
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod s3_client_proptests {
    use super::*;
    use proptest::prelude::*;

    fn arb_xml_corpus() -> impl Strategy<Value = String> {
        prop_oneof![
            any::<String>(),
            (0usize..=400, any::<String>()).prop_map(|(depth, inner)| {
                let open = "<a>".repeat(depth);
                let close = "</a>".repeat(depth);
                format!("<ListBucketResult>{open}{inner}{close}</ListBucketResult>")
            }),
            (0usize..=200, any::<String>()).prop_map(|(cut, extra)| {
                let sample = format!(
                    "\u{feff}<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>{extra}</NextContinuationToken><Contents><Key>a&amp;b&#65;.bin</Key><Size>12</Size><ETag>\"00\"</ETag></Contents></ListBucketResult>"
                );
                let mut end = cut.min(sample.len());
                while end > 0 && !sample.is_char_boundary(end) {
                    end -= 1;
                }
                sample[..end].to_string()
            }),
            (0usize..=200, any::<String>()).prop_map(|(cut, name)| {
                let sample = format!(
                    "<ListAllMyBucketsResult><Owner><ID>{name}</ID></Owner><Buckets><Bucket><Name>{name}</Name></Bucket></Buckets></ListAllMyBucketsResult>"
                );
                let mut end = cut.min(sample.len());
                while end > 0 && !sample.is_char_boundary(end) {
                    end -= 1;
                }
                sample[..end].to_string()
            }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_object_path_and_sigv4_signing_arbitrary_utf8_deterministic(
            endpoint in prop_oneof![
                Just("http://127.0.0.1:8080".to_string()),
                Just("https://s3.example.com:443/base".to_string()),
                any::<String>(),
            ],
            bucket in any::<String>(),
            key in any::<String>(),
            query in "[a-zA-Z0-9=&_%-]{0,64}",
            method in prop_oneof![
                Just("GET".to_string()),
                Just("PUT".to_string()),
                Just("HEAD".to_string()),
                Just("POST".to_string()),
                Just("DELETE".to_string()),
            ],
            payload in proptest::collection::vec(any::<u8>(), 0..=256),
        ) {
            let path = object_path(&bucket, &key);
            prop_assert!(path.starts_with('/'));
            let is_ascii_uri_safe = path.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b'%')
            });
            prop_assert!(is_ascii_uri_safe);

            let client = S3HttpClient::new(endpoint, "AKIA_PROP".to_string(), "SK_PROP".to_string());
            let fixed_dt = UtcDateTime::parse_rfc3339("2026-12-13T00:00:00Z").unwrap();
            let h1 = client.sign_request(&method, &path, &query, &[("x-s3nomi-sync", "true")], &payload, Some(fixed_dt));
            let h2 = client.sign_request(&method, &path, &query, &[("x-s3nomi-sync", "true")], &payload, Some(fixed_dt));

            prop_assert_eq!(h1.get("authorization"), h2.get("authorization"));
            prop_assert_eq!(h1.get("x-amz-date"), h2.get("x-amz-date"));
            prop_assert_eq!(h1.get("x-amz-content-sha256"), h2.get("x-amz-content-sha256"));
            prop_assert!(h1.contains_key("authorization"));
        }

        #[test]
        fn prop_xml_parsers_arbitrary_malformed_nested_truncated_no_panic(
            xml in arb_xml_corpus(),
            raw_bytes in proptest::collection::vec(any::<u8>(), 0..=512),
        ) {
            let _ = parse_list_objects_xml(&xml, "prop-bucket");
            let _ = parse_list_buckets_xml(&xml);

            let lossy = String::from_utf8_lossy(&raw_bytes);
            let _ = parse_list_objects_xml(&lossy, "prop-bucket");
            let _ = parse_list_buckets_xml(&lossy);
        }

        #[test]
        fn prop_s3_error_xml_and_http_error_sanitized_and_bounded_512b(
            code_raw in any::<String>(),
            msg_raw in any::<String>(),
            repeat_mult in 1usize..=64,
        ) {
            use crate::errors::{S3nomiError, S3nomiErrorCode, MAX_S3NOMI_ERROR_MESSAGE_BYTES};
            use crate::s3_client::xml::{parse_complete_multipart_upload_xml, parse_s3_error_xml};
            use crate::s3_utils::{is_unicode_bidi_control, is_zero_width_spoof_char};

            let poisoned_code = format!("\x1b[31m\u{202e}{code_raw}\u{200b}");
            let poisoned_msg = format!(
                "\x1b]52;c;AAAA\x07\u{009b}2J\r\n{}\u{2067}",
                msg_raw.repeat(repeat_mult.min(8))
            );
            let xml = format!("<Error><Code>{poisoned_code}</Code><Message>{poisoned_msg}</Message></Error>");

            let check_clean = |s: &str| -> Result<(), TestCaseError> {
                prop_assert!(s.len() <= MAX_S3NOMI_ERROR_MESSAGE_BYTES);
                let has_bad = s.chars().any(|c| {
                    c.is_control() || is_unicode_bidi_control(c) || is_zero_width_spoof_char(c)
                });
                prop_assert!(!has_bad);
                Ok(())
            };

            if let Some(parsed) = parse_s3_error_xml(&xml) {
                check_clean(&parsed.code)?;
                check_clean(&parsed.message)?;
            }
            if let Err(err) = parse_complete_multipart_upload_xml(&xml) {
                check_clean(&err.message)?;
            }
            let direct = S3nomiError::new(S3nomiErrorCode::Internal, &poisoned_msg);
            check_clean(&direct.message)?;
        }
    }
}

#[test]
fn test_get_object_range_sends_signed_range_if_match_and_zero_cachebust_query() {
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    let payload = b"0123456789abcdef".to_vec();
    let srv = TestS3Server::from_responses([MockHttpResponse::status(206)
        .with_header("Content-Range", "bytes 0-7/16")
        .with_header("ETag", "\"etag-fixed-37\"")
        .with_body(payload[..8].to_vec())]);

    let cli = S3HttpClient::new(srv.endpoint(), "AK_RANGE".into(), "SK_RANGE".into());
    let res = cli
        .get_object_range("my-bucket", "file.bin", 0, 7, Some("\"etag-fixed-37\""))
        .expect("range GET should succeed");
    assert_eq!(res.bytes, &payload[..8]);

    let recorded = srv.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].path, "/my-bucket/file.bin");
    assert!(
        recorded[0].query.is_empty(),
        "GET Range must never append cache-busting query params: {}",
        recorded[0].query
    );
    let auth = recorded[0].header("authorization").unwrap();
    assert!(
        auth.contains("SignedHeaders=host;if-match;range;x-amz-content-sha256;x-amz-date,"),
        "wire SigV4 Authorization must sign if-match and range: {auth}"
    );
    assert!(
        recorded[0].header("pragma").is_none(),
        "Range request must never send pragma header"
    );
}

#[test]
fn test_is_strict_s3nomi_official_endpoint_boundaries() {
    assert!(is_strict_s3nomi_official_endpoint("https://s3nomi.net"));
    assert!(is_strict_s3nomi_official_endpoint("https://s3.s3nomi.net"));
    assert!(is_strict_s3nomi_official_endpoint(
        "https://RELEASES.S3NOMI.NET.:8443/v1"
    ));
    assert!(is_strict_s3nomi_official_endpoint("https://s3nomi.net./"));
    assert!(!is_strict_s3nomi_official_endpoint(
        "https://evil-s3nomi.net"
    ));
    assert!(!is_strict_s3nomi_official_endpoint(
        "https://s3nomi.net.evil.com"
    ));
    assert!(!is_strict_s3nomi_official_endpoint("https://.s3nomi.net"));
    assert!(!is_strict_s3nomi_official_endpoint(
        "https://127.0.0.1:9000"
    ));
    assert!(!is_strict_s3nomi_official_endpoint("https://[::1]:9000"));
    assert!(!is_strict_s3nomi_official_endpoint("not-a-valid-url"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_native_strict_pq_x25519mlkem768_handshake_downgrade_and_enterprise_ca_gates() {
    use crate::errors::S3nomiErrorCode;
    use crate::s3_client::control_plane::fetch_public_share_capsule_with_client;
    use crate::s3_client::retry::extract_transport_security_error_for_endpoint;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    struct EphemeralTlsServer {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        accepted: Arc<AtomicUsize>,
        handshake_failures: Arc<AtomicUsize>,
        negotiated_groups: Arc<Mutex<Vec<Option<u16>>>>,
        negotiated_alpns: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl EphemeralTlsServer {
        fn start(server_config: Arc<rustls::ServerConfig>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let accepted = Arc::new(AtomicUsize::new(0));
            let handshake_failures = Arc::new(AtomicUsize::new(0));
            let negotiated_groups = Arc::new(Mutex::new(Vec::new()));
            let negotiated_alpns = Arc::new(Mutex::new(Vec::new()));

            let stop_c = Arc::clone(&stop);
            let accepted_c = Arc::clone(&accepted);
            let failures_c = Arc::clone(&handshake_failures);
            let groups_c = Arc::clone(&negotiated_groups);
            let alpns_c = Arc::clone(&negotiated_alpns);

            let handle = std::thread::spawn(move || {
                while !stop_c.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut tcp, _)) => {
                            accepted_c.fetch_add(1, Ordering::SeqCst);
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                            let _ = tcp.set_write_timeout(Some(std::time::Duration::from_secs(3)));
                            let mut conn =
                                rustls::ServerConnection::new(Arc::clone(&server_config)).unwrap();
                            let mut handshake_ok = false;
                            {
                                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                                let mut req_buf = Vec::new();
                                let mut tmp = [0u8; 1024];
                                loop {
                                    match tls.read(&mut tmp) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            req_buf.extend_from_slice(&tmp[..n]);
                                            handshake_ok = true;
                                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                if handshake_ok {
                                    let group = tls
                                        .conn
                                        .negotiated_key_exchange_group()
                                        .map(|g| u16::from(g.name()));
                                    let alpn = tls.conn.alpn_protocol().map(|a| a.to_vec());
                                    groups_c.lock().unwrap().push(group);
                                    alpns_c.lock().unwrap().push(alpn);

                                    let body = b"<ListAllMyBucketsResult></ListAllMyBucketsResult>";
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        body.len()
                                    );
                                    let _ = tls.write_all(resp.as_bytes());
                                    let _ = tls.write_all(body);
                                    let _ = tls.flush();
                                }
                            }
                            if !handshake_ok {
                                failures_c.fetch_add(1, Ordering::SeqCst);
                                continue;
                            }
                            conn.send_close_notify();
                            let _ = conn.write_tls(&mut tcp);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                addr,
                stop,
                accepted,
                handshake_failures,
                negotiated_groups,
                negotiated_alpns,
                handle: Some(handle),
            }
        }

        fn endpoint(&self) -> String {
            format!("https://127.0.0.1:{}", self.addr.port())
        }

        fn wait_handshake_failures(&self, expected: usize) -> usize {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                let count = self.handshake_failures.load(Ordering::SeqCst);
                if count >= expected || std::time::Instant::now() >= deadline {
                    return count;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }

    impl Drop for EphemeralTlsServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    // Build an isolated enterprise/test CA and leaf certificate for 127.0.0.1 / s3.s3nomi.net.
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().clone();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let leaf_params = rcgen::CertificateParams::new(vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "s3.s3nomi.net".to_string(),
    ])
    .unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();
    let cert_chain = vec![leaf_cert.der().clone(), ca_der.clone()];
    let leaf_key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
    );

    let mut trusted_roots = rustls::RootCertStore::empty();
    trusted_roots.add(ca_der.clone()).unwrap();

    // 1. Strict TLS 1.3 + X25519MLKEM768 server round-trip verifies `0x11ec` and ALPN `http/1.1`
    let mut pq_provider = rustls::crypto::aws_lc_rs::default_provider();
    pq_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let mut pq_server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(pq_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_chain.clone(), leaf_key_der.clone_key())
        .unwrap();
    pq_server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let pq_srv = EphemeralTlsServer::start(Arc::new(pq_server_cfg));

    let strict_client_with_test_ca =
        build_strict_s3nomi_pq_client_with_roots(trusted_roots.clone()).unwrap();
    let mut strict_s3_cli = S3HttpClient::new(pq_srv.endpoint(), "ak".into(), "sk".into());
    strict_s3_cli.custom_client_override = Some(strict_client_with_test_ca.clone());
    strict_s3_cli.strict_pq_override = Some(true);
    let buckets = strict_s3_cli
        .list_buckets()
        .expect("TLS 1.3 X25519MLKEM768 round-trip must succeed");
    assert!(buckets.is_empty());
    assert_eq!(
        *pq_srv.negotiated_groups.lock().unwrap(),
        vec![Some(0x11ec)],
        "ServerConnection::negotiated_key_exchange_group() must report X25519MLKEM768 (0x11ec)"
    );
    assert_eq!(
        *pq_srv.negotiated_alpns.lock().unwrap(),
        vec![Some(b"http/1.1".to_vec())],
        "use_preconfigured_tls client must advertise ALPN http/1.1"
    );

    // 2a. Classical-only X25519 TLS 1.3 server downgrade is rejected immediately as TlsPostQuantumDowngraded
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let mut classical_server_cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert_chain.clone(), leaf_key_der.clone_key())
            .unwrap();
    classical_server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let classical_srv = EphemeralTlsServer::start(Arc::new(classical_server_cfg));

    let mut classical_cli = S3HttpClient::new(classical_srv.endpoint(), "ak".into(), "sk".into());
    classical_cli.custom_client_override = Some(strict_client_with_test_ca.clone());
    classical_cli.strict_pq_override = Some(true);
    let classical_err = classical_cli
        .list_buckets()
        .expect_err("classical X25519-only server must be rejected in strict PQ mode");
    assert_eq!(
        classical_err.code,
        S3nomiErrorCode::TlsPostQuantumDowngraded,
        "unexpected error: {classical_err:?}"
    );
    assert_eq!(
        classical_srv.accepted.load(Ordering::SeqCst),
        1,
        "TlsPostQuantumDowngraded must fail closed on attempt 1 without futile retries"
    );
    assert_eq!(classical_srv.wait_handshake_failures(1), 1);

    // 2b. TLS 1.2-only server downgrade is rejected immediately as TlsPostQuantumDowngraded
    let tls12_provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut tls12_server_cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(tls12_provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert_chain.clone(), leaf_key_der.clone_key())
            .unwrap();
    tls12_server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls12_srv = EphemeralTlsServer::start(Arc::new(tls12_server_cfg));

    let mut tls12_cli = S3HttpClient::new(tls12_srv.endpoint(), "ak".into(), "sk".into());
    tls12_cli.custom_client_override = Some(strict_client_with_test_ca.clone());
    tls12_cli.strict_pq_override = Some(true);
    let tls12_err = tls12_cli
        .list_buckets()
        .expect_err("TLS 1.2-only server must be rejected in strict PQ mode");
    assert_eq!(
        tls12_err.code,
        S3nomiErrorCode::TlsPostQuantumDowngraded,
        "unexpected error: {tls12_err:?}"
    );
    assert_eq!(tls12_srv.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(tls12_srv.wait_handshake_failures(1), 1);

    // Also prove fetch_public_share_capsule_with_client fails immediately with TlsPostQuantumDowngraded
    let share_downgrade_err = fetch_public_share_capsule_with_client(
        &classical_srv.endpoint(),
        "sh_0123456789abcdef012345",
        std::time::Duration::from_secs(5),
        None,
        &strict_client_with_test_ca,
        true,
    )
    .expect_err(
        "public share capsule fetch must classify classical downgrade as TlsPostQuantumDowngraded",
    );
    assert_eq!(
        share_downgrade_err.code,
        S3nomiErrorCode::TlsPostQuantumDowngraded
    );

    // 3. Production STRICT_S3NOMI_PQ_CLIENT (webpki-roots only, 0 OS roots) rejects enterprise CA
    let prod_strict = get_strict_s3nomi_pq_client().expect("strict client init");
    let raw_err = prod_strict
        .get(format!("{}/", pq_srv.endpoint()))
        .send()
        .expect_err("production strict PQ client must reject untrusted enterprise rcgen CA");
    let classified = extract_transport_security_error_for_endpoint(&raw_err, true)
        .expect("untrusted enterprise CA rustls error must classify");
    assert_eq!(classified.code, S3nomiErrorCode::TlsPostQuantumDowngraded);

    let mut prod_strict_s3 = S3HttpClient::new(pq_srv.endpoint(), "ak".into(), "sk".into());
    prod_strict_s3.custom_client_override = Some(prod_strict.clone());
    prod_strict_s3.strict_pq_override = Some(true);
    let prod_s3_err = prod_strict_s3
        .list_buckets()
        .expect_err("S3HttpClient with production strict client must reject enterprise CA");
    assert_eq!(prod_s3_err.code, S3nomiErrorCode::TlsPostQuantumDowngraded);

    // Whereas opt-in standard PQ-preferred client with enterprise root added succeeds & negotiates 0x11ec!
    let opt_in_client = build_standard_pq_preferred_client_with_extra_roots(vec![ca_der]).unwrap();
    let mut opt_in_s3 = S3HttpClient::new(pq_srv.endpoint(), "ak".into(), "sk".into());
    opt_in_s3.custom_client_override = Some(opt_in_client);
    opt_in_s3.strict_pq_override = Some(false);
    opt_in_s3
        .list_buckets()
        .expect("opt-in enterprise root client must succeed");
    assert_eq!(
        pq_srv.negotiated_groups.lock().unwrap().last().copied(),
        Some(Some(0x11ec)),
        "standard PQ-preferred client must still negotiate X25519MLKEM768 when supported"
    );

    // 4. Runtime toggling of ALLOW_ENTERPRISE_OS_ROOTS takes effect immediately on existing S3HttpClient
    let _guard = AllowEnterpriseRootsTestGuard::acquire(false);
    let s3nomi_cli = S3HttpClient::new(
        "https://s3.s3nomi.net".to_string(),
        "ak".into(),
        "sk".into(),
    );
    assert!(s3nomi_cli.is_strict_pq_transport());
    assert!(std::ptr::eq(
        s3nomi_cli.http_client().unwrap(),
        get_strict_s3nomi_pq_client().unwrap()
    ));

    set_allow_enterprise_os_roots_global(true);
    assert!(!s3nomi_cli.is_strict_pq_transport());
    assert!(std::ptr::eq(
        s3nomi_cli.http_client().unwrap(),
        get_standard_pq_preferred_client().unwrap()
    ));

    set_allow_enterprise_os_roots_global(false);
    assert!(s3nomi_cli.is_strict_pq_transport());
    assert!(std::ptr::eq(
        s3nomi_cli.http_client().unwrap(),
        get_strict_s3nomi_pq_client().unwrap()
    ));
}

#[test]
fn test_copy_object_rebinds_s3n_bind_and_preserves_standalone_and_user_metadata() {
    use crate::crypto_v3::{
        derive_object_path_bind_tag_hex, seal_single_chunk_v3_slice,
        verify_object_path_bind_tag_ct, ENVELOPE_HEADER_LEN,
    };
    use crate::test_support::mock_s3::{
        HookAction, MockHttpResponse, StoredMockObject, TestS3Server,
    };

    let master_key = [0x33u8; 32];
    let enc = seal_single_chunk_v3_slice(b"zero copy object body payload!", master_key).unwrap();
    let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
    hdr32.copy_from_slice(&enc[..ENVELOPE_HEADER_LEN]);
    let src_bind =
        derive_object_path_bind_tag_hex(&master_key, "src-bucket", "docs/src.bin", &hdr32);
    let expected_dst_bind =
        derive_object_path_bind_tag_hex(&master_key, "dst-bucket", "archive/dst.bin", &hdr32);

    let srv = TestS3Server::with_hook(|req, _store| {
        if req.method == "PUT" && req.header("x-amz-copy-source").is_some() {
            // Assert client used REPLACE metadata directive explicitly while re-supplying standalone + user metadata!
            assert_eq!(
                req.header("x-amz-metadata-directive"),
                Some("REPLACE"),
                "CopyObject must use metadata-directive REPLACE so s3n-bind updates safely"
            );
            assert_eq!(req.header("x-amz-meta-standalone"), Some("true"));
            assert_eq!(
                req.header("x-amz-meta-classification"),
                Some("confidential")
            );
            assert_eq!(req.header("x-amz-meta-author"), Some("alice"));
        }
        HookAction::Delegate
    });
    srv.with_store(|st| {
        let mut obj = StoredMockObject::new("docs/src.bin", enc.to_vec(), "autonomi://dm-src");
        obj.standalone = true;
        obj.s3n_bind = Some(src_bind.clone());
        obj.user_metadata.insert(
            "x-amz-meta-classification".to_string(),
            "confidential".to_string(),
        );
        obj.user_metadata
            .insert("x-amz-meta-author".to_string(), "alice".to_string());
        st.put_object_record("src-bucket", obj);
        st.buckets.insert("dst-bucket".to_string());
    });

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    let put_res = client
        .copy_object(
            "src-bucket",
            "docs/src.bin",
            "dst-bucket",
            "archive/dst.bin",
            master_key,
        )
        .expect("copy_object should succeed");
    assert!(put_res.is_standalone);
    assert_eq!(
        put_res.s3n_bind.as_deref(),
        Some(expected_dst_bind.as_str())
    );

    let (dst_head, dst_user_meta) = client
        .head_object_with_user_metadata("dst-bucket", "archive/dst.bin")
        .expect("head copied dst");
    assert!(dst_head.is_standalone);
    assert_eq!(
        dst_head.s3n_bind.as_deref(),
        Some(expected_dst_bind.as_str())
    );
    assert_eq!(
        dst_user_meta
            .get("x-amz-meta-classification")
            .map(String::as_str),
        Some("confidential")
    );
    assert_eq!(
        dst_user_meta.get("x-amz-meta-author").map(String::as_str),
        Some("alice")
    );
    assert!(verify_object_path_bind_tag_ct(
        &master_key,
        "dst-bucket",
        "archive/dst.bin",
        &hdr32,
        dst_head.s3n_bind.as_deref().unwrap()
    ));

    // If source x-amz-meta-s3n-bind was forged/swapped, copy_object refuses to bless the swapped object!
    srv.with_store(|st| {
        st.get_object_mut("src-bucket", "docs/src.bin")
            .unwrap()
            .s3n_bind = Some("00".repeat(32));
    });
    let swap_err = client
        .copy_object(
            "src-bucket",
            "docs/src.bin",
            "dst-bucket",
            "archive/forged.bin",
            master_key,
        )
        .unwrap_err();
    assert_eq!(
        swap_err.code,
        crate::errors::S3nomiErrorCode::ServerObjectSwapDetected
    );

    // Conditional PUT helper supports both If-None-Match: * and If-Match CAS retries.
    let first_create = client
        .put_object_with_precondition(
            "dst-bucket",
            "cas.bin",
            bytes::Bytes::from_static(b"v1"),
            false,
            false,
            None,
            None,
            true,
        )
        .expect("initial If-None-Match: * create")
        .expect("applied");
    let conflict = client
        .put_object_with_precondition(
            "dst-bucket",
            "cas.bin",
            bytes::Bytes::from_static(b"v2"),
            false,
            false,
            None,
            None,
            true,
        )
        .expect("412 returns Ok(None)");
    assert!(conflict.is_none());

    let stale_cas = client
        .put_object_with_precondition(
            "dst-bucket",
            "cas.bin",
            bytes::Bytes::from_static(b"v2"),
            false,
            false,
            None,
            Some("stale-etag"),
            false,
        )
        .expect("412 on stale ETag returns Ok(None)");
    assert!(stale_cas.is_none());

    let matched_cas = client
        .put_object_with_precondition(
            "dst-bucket",
            "cas.bin",
            bytes::Bytes::from_static(b"v2"),
            false,
            false,
            None,
            Some(&first_create.etag),
            false,
        )
        .expect("matching ETag CAS succeeds");
    assert!(matched_cas.is_some());

    // Suppress unused MockHttpResponse import warning cleanly in hook test.
    let _ = MockHttpResponse::status(200);
}

#[test]
fn mock_versioning_notices_clearing_clamping_and_strict_mode_headers() {
    use crate::api::client::config::{AccountNoticeItem, BucketVersioningMode};
    use crate::errors::S3nomiErrorCode;
    use crate::test_support::mock_s3::{
        HookAction, MockHttpResponse, MockS3Store, StoredMockObject, TestS3Server,
    };
    use std::sync::Arc;

    // 45.3: AccountNoticeItem requires canonical mandatory fields and ignores removed aliases.
    assert!(serde_json::from_str::<AccountNoticeItem>(
        r#"{"id":"n1","created_at_ms":1,"kind":"k"}"#
    )
    .is_err());
    assert!(serde_json::from_str::<AccountNoticeItem>(r#"{"notice_id":"n1","kind":"k"}"#).is_err());
    assert!(
        serde_json::from_str::<AccountNoticeItem>(r#"{"notice_id":"n1","created_at_ms":1}"#)
            .is_err()
    );
    let notice_with_legacy_reason: AccountNoticeItem = serde_json::from_str(
        r#"{"notice_id":"n1","created_at_ms":1,"kind":"dmca","reason":"old","message":"msg"}"#,
    )
    .expect("valid canonical fields");
    assert_eq!(notice_with_legacy_reason.reason_code, None);

    let mut store = MockS3Store::default();
    store.buckets.insert("ver-bkt".to_string());
    store.objects.insert(
        ("ver-bkt".to_string(), "doc.bin".to_string()),
        StoredMockObject::new("doc.bin", b"hello".to_vec(), "autonomi://dm-1"),
    );
    store.add_notice(AccountNoticeItem {
        notice_id: "notice-valid-1".to_string(),
        created_at_ms: u64::MAX,
        kind: "billing".to_string(),
        share_id: None,
        bucket: Some("ver-bkt".to_string()),
        reason_code: Some("STORAGE_ALERT".to_string()),
        restore_eligible_after_ms: Some(9_999_999_999_999_999),
        acknowledged: false,
    });
    store.add_notice(AccountNoticeItem {
        notice_id: "../bad/id".to_string(),
        created_at_ms: 1_700_000_000_000,
        kind: "alert".to_string(),
        share_id: None,
        bucket: None,
        reason_code: Some("POISON".to_string()),
        restore_eligible_after_ms: None,
        acknowledged: false,
    });

    let srv = TestS3Server::start_with_store_and_hook(store, None);
    let client = S3HttpClient::new(srv.endpoint(), "ak".to_string(), "sk".to_string());

    // 1. Stateful TestS3Server versioning transitions: Unversioned -> EconomicCoalesced -> StrictS3 -> Suspended.
    assert_eq!(
        client.get_bucket_versioning("ver-bkt").unwrap(),
        BucketVersioningMode::Unversioned
    );
    assert_eq!(
        client
            .put_bucket_versioning("ver-bkt", BucketVersioningMode::EconomicCoalesced)
            .unwrap(),
        BucketVersioningMode::EconomicCoalesced
    );
    assert_eq!(
        client.get_bucket_versioning("ver-bkt").unwrap(),
        BucketVersioningMode::EconomicCoalesced
    );
    assert_eq!(
        client
            .put_bucket_versioning("ver-bkt", BucketVersioningMode::StrictS3)
            .unwrap(),
        BucketVersioningMode::StrictS3
    );
    assert_eq!(
        client.get_bucket_versioning("ver-bkt").unwrap(),
        BucketVersioningMode::StrictS3
    );
    assert_eq!(
        client
            .put_bucket_versioning("ver-bkt", BucketVersioningMode::Unversioned)
            .unwrap(),
        BucketVersioningMode::Unversioned
    );
    assert_eq!(
        client.get_bucket_versioning("ver-bkt").unwrap(),
        BucketVersioningMode::Unversioned
    );

    // 2. Notice header triggers pending count, list filters poison IDs & clamps dates, ack decrements count.
    let _ = client.list_objects("ver-bkt", "").unwrap();
    assert_eq!(client.advisory_headers().pending_notices, Some(2));

    let notices = client.list_account_notices().unwrap();
    assert_eq!(notices.len(), 1, "invalid notice_id must be filtered out");
    assert_eq!(notices[0].notice_id, "notice-valid-1");
    assert_eq!(notices[0].created_at_ms, 8_640_000_000_000_000);
    assert_eq!(
        notices[0].restore_eligible_after_ms,
        Some(8_640_000_000_000_000)
    );

    client
        .acknowledge_account_notice(&notices[0].notice_id)
        .unwrap();
    // Next notice-carrying 2xx response without x-s3nomi-pending-notices must clear cached count to 0.
    srv.with_store(|st| {
        st.notices.clear();
    });
    let _ = client.head_object("ver-bkt", "doc.bin").unwrap();
    assert_eq!(client.advisory_headers().pending_notices, Some(0));

    // Re-seed pending count via a custom ListObjectsV2 header, then verify clean ListObjectsV2 clears it to 0.
    srv.with_store(|st| {
        st.notices.push(AccountNoticeItem {
            notice_id: "notice-valid-2".to_string(),
            created_at_ms: 1_700_000_000_000,
            kind: "billing".to_string(),
            share_id: None,
            bucket: Some("ver-bkt".to_string()),
            reason_code: None,
            restore_eligible_after_ms: None,
            acknowledged: false,
        });
    });
    let _ = client.list_objects("ver-bkt", "").unwrap();
    assert_eq!(client.advisory_headers().pending_notices, Some(1));
    srv.with_store(|st| {
        st.notices.clear();
    });
    let _ = client.list_objects("ver-bkt", "").unwrap();
    assert_eq!(client.advisory_headers().pending_notices, Some(0));

    // 3. Unrecognized non-empty x-s3nomi-versioning-mode fails closed instead of defaulting.
    let srv_bad_hdr = TestS3Server::start_with_store_and_hook(
        MockS3Store::default(),
        Some(Arc::new(|req, _s| {
            if req.method == "GET" && req.query.contains("versioning") {
                return HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_body(
                            br#"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"#
                                .to_vec(),
                        )
                        .with_header("x-s3nomi-versioning-mode", "future-unknown-mode"),
                );
            }
            HookAction::Delegate
        })),
    );
    let bad_client = S3HttpClient::new(srv_bad_hdr.endpoint(), "ak".to_string(), "sk".to_string());
    let bad_err = bad_client.get_bucket_versioning("any-bkt").unwrap_err();
    assert_eq!(bad_err.code, S3nomiErrorCode::Internal);
    assert!(
        bad_err
            .message
            .contains("Unrecognized x-s3nomi-versioning-mode"),
        "unexpected error: {}",
        bad_err.message
    );
}

#[test]
fn data_plane_lapsed_natural_expiry_403_and_error_redaction() {
    use crate::errors::S3nomiErrorCode;
    use crate::s3_client::data_plane::ConditionalPutPrecondition;
    use crate::test_support::mock_s3::{MockS3Store, StoredMockObject, TestS3Server};

    let mut store = MockS3Store::default();
    store.buckets.insert("lapsed-dp".to_string());
    store.objects.insert(
        ("lapsed-dp".to_string(), "item.bin".to_string()),
        StoredMockObject::new("item.bin", b"cipher-bytes".to_vec(), "autonomi://dm-dp"),
    );
    store.objects.insert(
        (
            "lapsed-dp".to_string(),
            ".s3nomi-vault-canary.v3".to_string(),
        ),
        StoredMockObject::new(".s3nomi-vault-canary.v3", b"canary".to_vec(), "spooled"),
    );

    let srv = TestS3Server::start_with_store_and_hook(store, None);
    srv.set_lapsed_natural_expiry(true);
    let client = S3HttpClient::new(srv.endpoint(), "ak".to_string(), "sk".to_string());

    let head_err = client.head_object("lapsed-dp", "item.bin").unwrap_err();
    assert_eq!(
        head_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let canary_head_err = client
        .head_object("lapsed-dp", ".s3nomi-vault-canary.v3")
        .unwrap_err();
    assert_eq!(
        canary_head_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let put_err = client
        .put_object(
            "lapsed-dp",
            "new.bin",
            bytes::Bytes::from_static(b"123"),
            false,
        )
        .unwrap_err();
    assert_eq!(
        put_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let cond_put_err = client
        .put_object_conditional(
            "lapsed-dp",
            "cond.bin",
            bytes::Bytes::from_static(b"123"),
            false,
            false,
            None,
            ConditionalPutPrecondition::IfNoneMatchAny,
        )
        .unwrap_err();
    assert_eq!(
        cond_put_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let copy_err = client
        .copy_object(
            "lapsed-dp",
            "item.bin",
            "lapsed-dp",
            "copy.bin",
            [0x11u8; 32],
        )
        .unwrap_err();
    assert_eq!(
        copy_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let get_err = client.get_object("lapsed-dp", "item.bin").unwrap_err();
    assert_eq!(
        get_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let get_meta_err = client
        .get_object_with_metadata_and_size_hint("lapsed-dp", "item.bin", 12)
        .unwrap_err();
    assert_eq!(
        get_meta_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let get_opt_err = client
        .get_object_optional_with_etag("lapsed-dp", "item.bin", 1024)
        .unwrap_err();
    assert_eq!(
        get_opt_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let range_err = client
        .get_object_range("lapsed-dp", "item.bin", 0, 4, None)
        .unwrap_err();
    assert_eq!(
        range_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let mpu_create_err = client
        .create_multipart_upload("lapsed-dp", "mpu.bin")
        .unwrap_err();
    assert_eq!(
        mpu_create_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let mpu_part_err = client
        .upload_part(
            "lapsed-dp",
            "mpu.bin",
            "upload-1",
            1,
            bytes::Bytes::from_static(b"part"),
        )
        .unwrap_err();
    assert_eq!(
        mpu_part_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let mpu_complete_err = client
        .complete_multipart_upload(
            "lapsed-dp",
            "mpu.bin",
            "upload-1",
            &[(1, "\"etag1\"".to_string())],
            false,
            4,
        )
        .unwrap_err();
    assert_eq!(
        mpu_complete_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let mpu_abort_err = client
        .abort_multipart_upload("lapsed-dp", "mpu.bin", "upload-1")
        .unwrap_err();
    assert_eq!(
        mpu_abort_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    let tmp_dir = crate::test_support::TempTestDir::new("lapsed_dp_stream");
    let dst_file = tmp_dir.join("out.bin");
    let mut file_handle = std::fs::File::create(&dst_file).unwrap();
    let stream_err = client
        .stream_raw_object_to_file("lapsed-dp", "item.bin", 12, None, &mut file_handle)
        .unwrap_err();
    assert_eq!(
        stream_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );

    // Rescue endpoint remains reachable when lapsed_natural_expiry is active!
    let manifest_entries = client.get_bucket_manifest("lapsed-dp").unwrap();
    assert_eq!(manifest_entries.len(), 2);
    assert!(manifest_entries.iter().any(|e| e.key == "item.bin"));

    // Error body redaction scrubs credentials/secret parameters in classify_s3_http_error_with_headers.
    let mut headers = http::header::HeaderMap::new();
    headers.insert(
        "x-s3nomi-deactivation-reason",
        http::header::HeaderValue::from_static("lapsed_natural_expiry"),
    );
    let redacted_lapsed = S3HttpClient::classify_s3_http_error_with_headers(
        "TestOp",
        http::StatusCode::FORBIDDEN,
        &headers,
        "denied Authorization=Bearer secret-tok-123456 &X-Amz-Signature=deadbeef1234567890",
    );
    assert!(!redacted_lapsed.message.contains("secret-tok-123456"));
    assert!(!redacted_lapsed.message.contains("deadbeef1234567890"));
}

#[test]
fn test_ndjson_optional_size_rejects_negative_float_bool_empty_plus_and_accepts_u64_max_and_null() {
    use crate::errors::S3nomiErrorCode;
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    #[derive(Debug, serde::Deserialize)]
    struct Wrapper {
        #[serde(
            default,
            deserialize_with = "super::control_plane::deserialize_optional_non_negative_u64_for_test"
        )]
        size: Option<u64>,
    }

    let missing: Wrapper = serde_json::from_str("{}").expect("missing field -> None");
    assert_eq!(missing.size, None);
    let null_val: Wrapper = serde_json::from_str(r#"{"size":null}"#).expect("null -> None");
    assert_eq!(null_val.size, None);
    let zero: Wrapper = serde_json::from_str(r#"{"size":0}"#).expect("0 -> Some(0)");
    assert_eq!(zero.size, Some(0));
    let max_val: Wrapper =
        serde_json::from_str(&format!(r#"{{"size":{}}}"#, u64::MAX)).expect("u64::MAX");
    assert_eq!(max_val.size, Some(u64::MAX));
    let max_str: Wrapper =
        serde_json::from_str(&format!(r#"{{"size":"{}"}}"#, u64::MAX)).expect("u64::MAX str");
    assert_eq!(max_str.size, Some(u64::MAX));

    for bad in [
        r#"{"size":-1}"#,
        r#"{"size":1.5}"#,
        r#"{"size":true}"#,
        r#"{"size":""}"#,
        r#"{"size":"   "}"#,
        r#"{"size":"+5"}"#,
        r#"{"size":"-1"}"#,
        r#"{"size":"abc"}"#,
        r#"{"size":"18446744073709551616"}"#,
    ] {
        assert!(
            serde_json::from_str::<Wrapper>(bad).is_err(),
            "expected invalid optional size payload {bad} to fail closed"
        );
    }

    // End-to-end NDJSON manifest stream: negative size rejected, u64::MAX accepted.
    let neg_srv = TestS3Server::from_responses([MockHttpResponse::status(200)
        .with_header("Content-Type", "application/x-ndjson")
        .with_body(r#"{"key":"neg.bin","size":-1,"etag":"e1","datamap":"dm-1"}"#)]);
    let neg_client = S3HttpClient::new(neg_srv.endpoint(), "ak".into(), "sk".into());
    assert!(neg_client
        .fold_bucket_manifest_ndjson(
            "b1",
            &ManifestQueryOptions::default(),
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .is_err());

    let max_body = format!(
        r#"{{"key":"max.bin","size":{},"etag":"e1","datamap":"dm-1"}}"#,
        u64::MAX
    );
    let max_srv = TestS3Server::from_responses([MockHttpResponse::status(200)
        .with_header("Content-Type", "application/x-ndjson")
        .with_body(max_body)]);
    let max_client = S3HttpClient::new(max_srv.endpoint(), "ak".into(), "sk".into());
    let entries = max_client
        .fold_bucket_manifest_ndjson(
            "b1",
            &ManifestQueryOptions::default(),
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .expect("u64::MAX NDJSON record should succeed");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].size, u64::MAX);

    // Export streaming: missing each mandatory field fails closed, and stream-error still classifies.
    for (label, body) in [
        (
            "key",
            r#"{"size":10,"etag":"e1","datamap":"dm-1"}"#.to_string(),
        ),
        (
            "size",
            r#"{"key":"a.bin","etag":"e1","datamap":"dm-1"}"#.to_string(),
        ),
        (
            "size-null",
            r#"{"key":"a.bin","size":null,"etag":"e1","datamap":"dm-1"}"#.to_string(),
        ),
        (
            "etag",
            r#"{"key":"a.bin","size":10,"datamap":"dm-1"}"#.to_string(),
        ),
        (
            "datamap",
            r#"{"key":"a.bin","size":10,"etag":"e1"}"#.to_string(),
        ),
    ] {
        let srv = TestS3Server::from_responses([MockHttpResponse::status(200)
            .with_header("Content-Type", "application/x-ndjson")
            .with_body(body)]);
        let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
        let err = client
            .stream_bucket_manifest_pages_for_export(
                "b1",
                &ManifestQueryOptions::default(),
                true,
                |_| Ok(()),
            )
            .expect_err(&format!("export NDJSON missing {label} must fail closed"));
        assert_eq!(err.code, S3nomiErrorCode::Internal, "case {label}");
    }

    let err_marker_srv = TestS3Server::from_responses([MockHttpResponse::status(200)
        .with_header("Content-Type", "application/x-ndjson")
        .with_body(r#"{"type":"s3nomi:stream-error","status":403,"message":"denied"}"#)]);
    let err_marker_client = S3HttpClient::new(err_marker_srv.endpoint(), "ak".into(), "sk".into());
    let marker_err = err_marker_client
        .stream_bucket_manifest_pages_for_export(
            "b1",
            &ManifestQueryOptions::default(),
            true,
            |_| Ok(()),
        )
        .expect_err("stream-error marker must still fail with AuthFailed");
    assert_eq!(marker_err.code, S3nomiErrorCode::AuthFailed);
}

#[test]
fn strict_pq_tls_pins_s3nomi_link_subdomains_and_canonicalizes_www_apex() {
    assert!(crate::s3_client::is_strict_s3nomi_official_endpoint(
        "https://s3nomi.link"
    ));
    assert!(crate::s3_client::is_strict_s3nomi_official_endpoint(
        "https://www.s3nomi.link/s/sh_abc"
    ));
    assert!(crate::s3_client::is_strict_s3nomi_official_endpoint(
        "https://edge.s3nomi.link./s/sh_abc"
    ));
    assert!(!crate::s3_client::is_strict_s3nomi_official_endpoint(
        "https://evil-s3nomi.link"
    ));
    assert!(!crate::s3_client::is_strict_s3nomi_official_endpoint(
        "https://s3nomi.link.evil.com"
    ));
    assert_eq!(
        crate::s3_client::canonicalize_official_www_url("https://www.s3nomi.link"),
        "https://s3nomi.link"
    );
    assert_eq!(
        crate::s3_client::canonicalize_official_www_url("https://www.s3nomi.net/api/pair/init"),
        "https://s3nomi.net/api/pair/init"
    );
}

#[test]
fn wasm_xhr_skips_cache_control_injection_on_pairing_relay_endpoints() {
    let hdrs = http::HeaderMap::new();
    let s3_hdrs = crate::s3_client::types::collect_wasm_xhr_request_headers_for_url(
        "GET",
        "https://s3.s3nomi.net/bucket/key",
        &hdrs,
    );
    assert!(s3_hdrs.iter().any(|(k, _)| k == "cache-control"));

    let pair_hdrs = crate::s3_client::types::collect_wasm_xhr_request_headers_for_url(
        "GET",
        "https://s3nomi.net/api/pair/lookup?slot=abc",
        &hdrs,
    );
    assert!(!pair_hdrs.iter().any(|(k, _)| k == "cache-control"));
}

#[test]
fn ndjson_manifest_requests_always_pass_explicit_limit_and_unpaged_mock_omits_has_more() {
    use crate::test_support::mock_s3::{StoredMockObject, TestS3Server};

    let srv = TestS3Server::start();
    srv.with_store(|st| {
        st.buckets.insert("paged-ndjson".to_string());
        for i in 0..5usize {
            let key = format!("obj_{i}.bin");
            st.objects.insert(
                ("paged-ndjson".to_string(), key.clone()),
                StoredMockObject {
                    key,
                    bytes: vec![0x22; 16],
                    etag: format!("\"etag-{i}\""),
                    datamap: format!("autonomi://dm-{i}"),
                    batch_offset: 0,
                    file_length: 16,
                    standalone: true,
                    last_modified: "2026-12-01 12:00:00".to_string(),
                    version_id: None,
                    is_latest: Some(true),
                    s3n_bind: None,
                    user_metadata: std::collections::BTreeMap::new(),
                },
            );
        }
    });

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());

    // 1. Default `fold_bucket_manifest_ndjson` passes explicit `limit=1000`.
    let default_items = client
        .fold_bucket_manifest_ndjson(
            "paged-ndjson",
            &ManifestQueryOptions::default(),
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .expect("default NDJSON fold should succeed");
    assert_eq!(default_items.len(), 5);
    let default_reqs = srv.take_requests();
    assert_eq!(default_reqs.len(), 1);
    assert_eq!(default_reqs[0].query_param("format"), Some("ndjson"));
    assert_eq!(default_reqs[0].query_param("limit"), Some("1000"));

    // 2. Multi-page `fold_bucket_manifest_ndjson` with `page_limit: Some(2)` sends `limit=2` on every page.
    let paged_items = client
        .fold_bucket_manifest_ndjson(
            "paged-ndjson",
            &ManifestQueryOptions {
                page_limit: Some(2),
                ..ManifestQueryOptions::default()
            },
            Vec::new,
            |acc, entry| acc.push(entry),
        )
        .expect("multi-page NDJSON fold should succeed");
    assert_eq!(paged_items.len(), 5);
    let paged_reqs = srv.take_requests();
    assert_eq!(paged_reqs.len(), 3);
    for req in &paged_reqs {
        assert_eq!(req.query_param("format"), Some("ndjson"));
        assert_eq!(req.query_param("limit"), Some("2"));
    }

    // 3. `stream_bucket_manifest_pages_for_export` with `page_limit: None` passes explicit `limit=1000`.
    let mut exported_count = 0usize;
    let outcome = client
        .stream_bucket_manifest_pages_for_export(
            "paged-ndjson",
            &ManifestQueryOptions::default(),
            true,
            |page| {
                page.for_each_ref_and_zeroize(|_| {
                    exported_count += 1;
                    Ok(())
                })
            },
        )
        .expect("NDJSON export stream should succeed");
    assert_eq!(outcome, RemoteManifestStreamOutcome::Completed);
    assert_eq!(exported_count, 5);
    let export_reqs = srv.take_requests();
    assert_eq!(export_reqs.len(), 1);
    assert_eq!(export_reqs[0].query_param("format"), Some("ndjson"));
    assert_eq!(export_reqs[0].query_param("limit"), Some("1000"));

    // 4. Option A mock contract: raw `?format=ndjson` WITHOUT `limit` streams all items and omits `x-s3nomi-has-more`.
    let raw_http = reqwest::blocking::Client::builder()
        .no_proxy()
        .build()
        .unwrap();
    let resp = raw_http
        .get(format!(
            "{}/_s3nomi/manifest/paged-ndjson?format=ndjson",
            srv.endpoint()
        ))
        .send()
        .expect("raw unpaged NDJSON GET");
    assert_eq!(resp.status().as_u16(), 200);
    assert!(resp.headers().get("x-s3nomi-has-more").is_none());
    assert!(resp.headers().get("x-s3nomi-next-cursor").is_none());
    let body = resp.text().unwrap();
    assert_eq!(body.lines().count(), 5);
}

#[test]
fn remote_manifest_export_falls_back_to_paginated_json_when_ndjson_returns_object_too_large() {
    use crate::test_support::mock_s3::{
        HookAction, MockHttpResponse, StoredMockObject, TestS3Server,
    };
    use crate::transfer_engine::manifest_archive::{
        export_remote_bucket_manifest_to_writer, ManifestArchiveFormat,
    };

    let srv = TestS3Server::with_hook(|req, _store| {
        if req.method == "GET"
            && req.path == "/_s3nomi/manifest/oversized-ndjson"
            && req.query_param("format") == Some("ndjson")
        {
            return HookAction::Respond(
                MockHttpResponse::status(200)
                    .with_header("Content-Type", "application/x-ndjson")
                    .with_declared_content_length(CONTROL_PLANE_BODY_LIMIT + 1),
            );
        }
        HookAction::Delegate
    });
    srv.with_store(|st| {
        st.buckets.insert("oversized-ndjson".to_string());
        for i in 0..3usize {
            let key = format!("item_{i}.bin");
            st.objects.insert(
                ("oversized-ndjson".to_string(), key.clone()),
                StoredMockObject {
                    key,
                    bytes: vec![0x33; 16],
                    etag: format!("\"etag-{i}\""),
                    datamap: format!("autonomi://dm-{i}"),
                    batch_offset: 0,
                    file_length: 16,
                    standalone: true,
                    last_modified: "2026-12-01 12:00:00".to_string(),
                    version_id: None,
                    is_latest: Some(true),
                    s3n_bind: None,
                    user_metadata: std::collections::BTreeMap::new(),
                },
            );
        }
    });

    let client = S3HttpClient::new(srv.endpoint(), "ak".into(), "sk".into());
    let mut out = Vec::new();
    let summary = export_remote_bucket_manifest_to_writer(
        &client,
        "oversized-ndjson",
        &ManifestQueryOptions::default(),
        ManifestArchiveFormat::PlainNdjson,
        None,
        &mut out,
    )
    .expect("export should fall back cleanly to paginated JSON on Page-0 ObjectTooLargeForBuffer");
    assert_eq!(summary.exported_entries, 3);
    assert_eq!(String::from_utf8(out).unwrap().lines().count(), 3);
}

#[test]
fn captures_devnet_gateway_header_on_responses_and_endpoint_registry() {
    use crate::s3_client::types::parse_devnet_gateway_header;
    use crate::s3_client::{clear_devnet_gateway_flag_for_endpoint, is_devnet_gateway_endpoint};
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    let mut hdrs = http::HeaderMap::new();
    assert_eq!(parse_devnet_gateway_header(&hdrs), None);
    hdrs.insert("x-s3nomi-devnet", "1".parse().unwrap());
    assert_eq!(parse_devnet_gateway_header(&hdrs), Some(true));
    hdrs.insert("x-s3nomi-devnet", "TRUE".parse().unwrap());
    assert_eq!(parse_devnet_gateway_header(&hdrs), Some(true));
    hdrs.insert("x-s3nomi-devnet", "0".parse().unwrap());
    assert_eq!(parse_devnet_gateway_header(&hdrs), Some(false));
    hdrs.insert("x-s3nomi-devnet", "false".parse().unwrap());
    assert_eq!(parse_devnet_gateway_header(&hdrs), Some(false));
    hdrs.insert("x-s3nomi-devnet", "maybe".parse().unwrap());
    assert_eq!(parse_devnet_gateway_header(&hdrs), None);

    let srv = TestS3Server::with_hook(|req, _store| {
        if req.method == "HEAD" && req.path == "/devnet-bkt/probe.bin" {
            return HookAction::Respond(
                MockHttpResponse::status(200)
                    .with_header("ETag", "\"etag-devnet-1\"")
                    .with_header("Content-Length", "16")
                    .with_header("x-s3nomi-devnet", "1"),
            );
        }
        if req.method == "PUT" && req.path == "/devnet-bkt/put.bin" {
            return HookAction::Respond(
                MockHttpResponse::status(200)
                    .with_header("ETag", "\"etag-put-1\"")
                    .with_header("x-s3nomi-devnet", "true"),
            );
        }
        HookAction::Delegate
    });
    let endpoint = srv.endpoint();
    clear_devnet_gateway_flag_for_endpoint(&endpoint);
    assert!(!is_devnet_gateway_endpoint(&endpoint));

    let client = S3HttpClient::new(endpoint.clone(), "ak".into(), "sk".into());
    assert!(!client.is_devnet_gateway());

    let head = client
        .head_object("devnet-bkt", "probe.bin")
        .expect("head object succeeds");
    assert!(head.is_devnet_gateway);
    assert!(client.is_devnet_gateway());
    assert!(is_devnet_gateway_endpoint(&endpoint));

    let put = client
        .put_object("devnet-bkt", "put.bin", vec![0xaa; 16], false)
        .expect("put object succeeds");
    assert!(put.is_devnet_gateway);

    clear_devnet_gateway_flag_for_endpoint(&endpoint);
    assert!(!client.is_devnet_gateway());
}

#[test]
fn live_mutating_sigv4_requests_receive_distinct_signed_invocation_ids() {
    let client = S3HttpClient::new(
        "https://s3.s3nomi.example.com".to_string(),
        "AKIA_REPLAY".to_string(),
        "SECRET_REPLAY".to_string(),
    );

    for method in ["DELETE", "PUT", "POST", "PATCH"] {
        let first = client.sign_request(method, "/bucket/item.bin", "", &[], b"payload", None);
        let second = client.sign_request(method, "/bucket/item.bin", "", &[], b"payload", None);

        let id1 = first
            .get("amz-sdk-invocation-id")
            .and_then(|v| v.to_str().ok())
            .expect("first mutating request must carry amz-sdk-invocation-id");
        let id2 = second
            .get("amz-sdk-invocation-id")
            .and_then(|v| v.to_str().ok())
            .expect("second mutating request must carry amz-sdk-invocation-id");
        assert_eq!(id1.len(), 48);
        assert_eq!(id2.len(), 48);
        assert!(id1
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_ne!(
            id1, id2,
            "consecutive {method} requests must receive distinct invocation IDs"
        );

        let auth1 = first
            .get(http::header::AUTHORIZATION)
            .unwrap()
            .to_str()
            .unwrap();
        let auth2 = second
            .get(http::header::AUTHORIZATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth1.contains("amz-sdk-invocation-id"));
        assert!(auth2.contains("amz-sdk-invocation-id"));
        assert_ne!(
            auth1, auth2,
            "consecutive {method} requests must produce distinct SigV4 signatures"
        );
    }
}

#[test]
fn read_only_and_fixed_timestamp_sigv4_requests_omit_injected_invocation_id() {
    let client = S3HttpClient::new(
        "https://s3.s3nomi.example.com".to_string(),
        "AKIA_REPLAY".to_string(),
        "SECRET_REPLAY".to_string(),
    );
    let fixed_dt = UtcDateTime::from_ymd_hms(2026, 6, 15, 12, 0, 0).unwrap();

    for method in ["GET", "HEAD"] {
        let headers = client.sign_request(method, "/bucket/item.bin", "", &[], &[], None);
        assert!(
            headers.get("amz-sdk-invocation-id").is_none(),
            "{method} request must not inject amz-sdk-invocation-id"
        );
    }

    for method in ["PUT", "DELETE", "POST", "PATCH"] {
        let headers =
            client.sign_request(method, "/bucket/item.bin", "", &[], b"data", Some(fixed_dt));
        assert!(
            headers.get("amz-sdk-invocation-id").is_none(),
            "deterministic {method} request with explicit timestamp must not inject amz-sdk-invocation-id"
        );
    }

    let caller_supplied = client.sign_request(
        "DELETE",
        "/bucket/item.bin",
        "",
        &[("Amz-Sdk-Invocation-Id", "custom-caller-id-123")],
        &[],
        None,
    );
    assert_eq!(
        caller_supplied
            .get("amz-sdk-invocation-id")
            .and_then(|v| v.to_str().ok()),
        Some("custom-caller-id-123")
    );
}

#[test]
fn bucket_datamap_policy_round_trips_detects_conflicts_and_respects_gateway_interop() {
    use crate::crypto_v3::derive_tenant_datamap_keypair_v1;
    use crate::errors::S3nomiErrorCode;
    use crate::s3_client::BucketDataMapPolicyMode;
    use crate::test_support::mock_s3::TestS3Server;

    let srv = TestS3Server::start();
    srv.create_bucket("sealed-vault");
    srv.create_bucket("interop-vault");

    let client = S3HttpClient::new(srv.endpoint(), "AK_DM".into(), "SK_DM".into());
    let kp_a = derive_tenant_datamap_keypair_v1(&[0x1Au8; 32]).unwrap();
    let kp_b = derive_tenant_datamap_keypair_v1(&[0x2Bu8; 32]).unwrap();
    let pk_a = kp_a.pubkey_b64().unwrap();
    let fp_a = kp_a.fingerprint_hex();
    let pk_b = kp_b.pubkey_b64().unwrap();
    let fp_b = kp_b.fingerprint_hex();

    // Initially unconfigured.
    let initial = client.get_bucket_datamap_policy("sealed-vault").unwrap();
    assert_eq!(initial.mode, BucketDataMapPolicyMode::Unconfigured);

    // Register tenant-sealed public key and verify round-trip.
    let registered = client
        .put_bucket_datamap_pubkey("sealed-vault", &pk_a, Some(&fp_a))
        .unwrap();
    assert_eq!(registered.mode, BucketDataMapPolicyMode::TenantSealed);
    assert_eq!(registered.fingerprint_hex.as_deref(), Some(fp_a.as_str()));

    let fetched = client.get_bucket_datamap_policy("sealed-vault").unwrap();
    assert_eq!(fetched.mode, BucketDataMapPolicyMode::TenantSealed);
    assert_eq!(fetched.pubkey.as_deref(), Some(pk_a.as_str()));

    // Registering a conflicting fingerprint on the same bucket must fail closed with 409.
    let conflict = client
        .put_bucket_datamap_pubkey("sealed-vault", &pk_b, Some(&fp_b))
        .expect_err("conflicting fingerprint must fail closed");
    assert_eq!(conflict.code, S3nomiErrorCode::AlreadyExists);
    assert!(conflict.message.contains("409"));

    // Explicit gateway_interop succeeds on an empty bucket and rejects inline pubkey header override.
    let interop = client
        .put_bucket_datamap_policy(
            "interop-vault",
            BucketDataMapPolicyMode::GatewayInterop,
            None,
            None,
        )
        .unwrap();
    assert_eq!(interop.mode, BucketDataMapPolicyMode::GatewayInterop);

    let header_conflict = client
        .clone()
        .with_datamap_pubkey(Some(pk_a.clone()))
        .put_object(
            "interop-vault",
            "test.bin",
            bytes::Bytes::from_static(&[0x42; 64]),
            true,
        )
        .expect_err("inline pubkey header must not override explicit gateway_interop");
    assert_eq!(header_conflict.code, S3nomiErrorCode::AlreadyExists);

    // Downgrading a bucket holding an s3dm1: object to gateway_interop fails closed with 409.
    let sealed_dm =
        crate::crypto_v3::seal_tenant_datamap_v1(kp_a.pubkey(), r#"{"chunk_identifiers":[]}"#)
            .unwrap();
    srv.put_object(
        "sealed-vault",
        "obj.bin",
        vec![0xAA; 48],
        sealed_dm.as_str(),
    );
    let downgrade_err = client
        .put_bucket_datamap_policy(
            "sealed-vault",
            BucketDataMapPolicyMode::GatewayInterop,
            None,
            None,
        )
        .expect_err("downgrading bucket with s3dm1: objects must fail closed");
    assert_eq!(downgrade_err.code, S3nomiErrorCode::AlreadyExists);
}

#[test]
fn put_object_and_multipart_attach_datamap_pubkey_header_when_configured() {
    use crate::crypto_v3::derive_tenant_datamap_keypair_v1;
    use crate::test_support::mock_s3::TestS3Server;

    let srv = TestS3Server::start();
    srv.create_bucket("hdr-bucket");

    let kp = derive_tenant_datamap_keypair_v1(&[0x3Cu8; 32]).unwrap();
    let pk_b64 = kp.pubkey_b64().unwrap();
    let client = S3HttpClient::new(srv.endpoint(), "AK_HDR".into(), "SK_HDR".into())
        .with_datamap_pubkey(Some(pk_b64.clone()));

    client
        .put_object(
            "hdr-bucket",
            "single.bin",
            bytes::Bytes::from_static(&[0x55; 64]),
            true,
        )
        .expect("single put succeeds");
    let _uid = client
        .create_multipart_upload("hdr-bucket", "multi.bin")
        .expect("multipart initiate succeeds");

    let reqs = srv.recorded_requests();
    let put_req = reqs
        .iter()
        .find(|r| r.method == "PUT" && r.path == "/hdr-bucket/single.bin")
        .expect("single put recorded");
    assert_eq!(
        put_req.header("x-s3nomi-datamap-pubkey"),
        Some(pk_b64.as_str())
    );
    let mpu_req = reqs
        .iter()
        .find(|r| r.method == "POST" && r.path == "/hdr-bucket/multi.bin")
        .expect("multipart initiate recorded");
    assert_eq!(
        mpu_req.header("x-s3nomi-datamap-pubkey"),
        Some(pk_b64.as_str())
    );

    // Without datamap_pubkey configured, header is omitted.
    let plain_client = S3HttpClient::new(srv.endpoint(), "AK_HDR".into(), "SK_HDR".into());
    plain_client
        .put_object(
            "hdr-bucket",
            "plain.bin",
            bytes::Bytes::from_static(&[0x55; 64]),
            true,
        )
        .expect("plain put succeeds");
    let plain_req = srv
        .recorded_requests()
        .into_iter()
        .find(|r| r.method == "PUT" && r.path == "/hdr-bucket/plain.bin")
        .expect("plain put recorded");
    assert!(plain_req.header("x-s3nomi-datamap-pubkey").is_none());
}

#[test]
fn fetch_encrypted_autonomi_chunk_verifies_content_hash_and_rejects_tampering() {
    use crate::errors::S3nomiErrorCode;
    use crate::test_support::mock_s3::TestS3Server;

    let srv = TestS3Server::start();
    let payload = b"encrypted-autonomi-chunk-bytes-verified".to_vec();
    let expected_addr = srv.with_store(|st| st.store_blind_chunk(payload.clone()));
    let valid_hex = hex::encode(expected_addr);

    let tampered_payload = b"TAMPERED-autonomi-chunk-bytes-corrupt!".to_vec();
    let fake_addr = [0x9Eu8; 32];
    let fake_hex = hex::encode(fake_addr);
    srv.with_store(|st| {
        st.blind_chunks.insert(fake_hex.clone(), tampered_payload);
    });

    let client = S3HttpClient::new(srv.endpoint(), "AK_CHK".into(), "SK_CHK".into());

    // Valid chunk passes content-hash verification (uppercase hex accepted and lowercased on wire).
    let got = client
        .fetch_encrypted_autonomi_chunk(&valid_hex.to_ascii_uppercase())
        .expect("valid chunk fetch succeeds");
    assert_eq!(got, payload);

    // Tampered chunk fails closed with ServerFakeCommitDetected.
    let tamper_err = client
        .fetch_encrypted_autonomi_chunk(&fake_hex)
        .expect_err("tampered chunk must fail content-hash verification");
    assert_eq!(tamper_err.code, S3nomiErrorCode::ServerFakeCommitDetected);

    // Missing chunk returns NotFound with ChunkNotFound.
    let missing_hex = hex::encode([0x44u8; 32]);
    let missing_err = client
        .fetch_encrypted_autonomi_chunk(&missing_hex)
        .expect_err("missing chunk must return NotFound");
    assert_eq!(missing_err.code, S3nomiErrorCode::NotFound);
    assert!(missing_err.message.contains("ChunkNotFound"));

    // Malformed xornames fail closed before issuing any HTTP request.
    let before = srv.recorded_requests().len();
    for bad in ["", "abcd", "../secret", "zz".repeat(32).as_str()] {
        let err = client
            .fetch_encrypted_autonomi_chunk(bad)
            .expect_err("malformed xorname must fail client-side");
        assert_eq!(err.code, S3nomiErrorCode::OutOfBandCoordinateInvalid);
    }
    assert_eq!(srv.recorded_requests().len(), before);
}

#[test]
fn put_bucket_datamap_policy_rejects_mismatched_response_pubkey_and_fingerprint_without_caching() {
    use crate::crypto_v3::derive_tenant_datamap_keypair_v1;
    use crate::errors::S3nomiErrorCode;
    use crate::s3_client::{
        cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
        BucketDataMapPolicyMode,
    };
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    let srv = TestS3Server::start();
    srv.create_bucket("verify-put-fp");
    srv.create_bucket("verify-put-pk");
    srv.create_bucket("verify-put-bad-pk");
    srv.create_bucket("verify-put-no-fp");

    let client = S3HttpClient::new(srv.endpoint(), "AK_PUTV".into(), "SK_PUTV".into());
    let kp_a = derive_tenant_datamap_keypair_v1(&[0x51u8; 32]).unwrap();
    let kp_b = derive_tenant_datamap_keypair_v1(&[0x62u8; 32]).unwrap();
    let pk_a = kp_a.pubkey_b64().unwrap();
    let fp_a = kp_a.fingerprint_hex();
    let pk_b = kp_b.pubkey_b64().unwrap();
    let fp_b = kp_b.fingerprint_hex();

    // Caller-supplied fingerprint mismatch fails closed before sending HTTP.
    let before = srv.recorded_requests().len();
    let caller_mismatch = client
        .put_bucket_datamap_pubkey("verify-put-fp", &pk_a, Some(&fp_b))
        .expect_err("caller fingerprint mismatch must fail closed");
    assert_eq!(caller_mismatch.code, S3nomiErrorCode::AuthFailed);
    assert_eq!(srv.recorded_requests().len(), before);

    // Server returning mismatched fingerprint_hex fails closed without caching (even when caller omitted fingerprint_hex).
    srv.enqueue_response(
        MockHttpResponse::status(200).with_json(
            serde_json::json!({
                "bucket": "verify-put-no-fp",
                "mode": "tenant_sealed",
                "pubkey": pk_a,
                "fingerprint_hex": fp_b,
            })
            .to_string(),
        ),
    );
    let resp_fp_err = client
        .put_bucket_datamap_pubkey("verify-put-no-fp", &pk_a, None)
        .expect_err("server fingerprint mismatch must fail closed");
    assert_eq!(resp_fp_err.code, S3nomiErrorCode::AuthFailed);
    assert!(cached_bucket_datamap_policy(&srv.endpoint(), "AK_PUTV", "verify-put-no-fp").is_none());

    // Server returning mismatched pubkey alongside matching fingerprint_hex fails closed without caching.
    srv.enqueue_response(
        MockHttpResponse::status(200).with_json(
            serde_json::json!({
                "bucket": "verify-put-pk",
                "mode": "tenant_sealed",
                "pubkey": pk_b,
                "fingerprint_hex": fp_a,
            })
            .to_string(),
        ),
    );
    let resp_pk_err = client
        .put_bucket_datamap_pubkey("verify-put-pk", &pk_a, Some(&fp_a))
        .expect_err("server pubkey mismatch must fail closed");
    assert_eq!(resp_pk_err.code, S3nomiErrorCode::AuthFailed);
    assert!(cached_bucket_datamap_policy(&srv.endpoint(), "AK_PUTV", "verify-put-pk").is_none());

    // Server returning unparseable pubkey fails closed without caching.
    srv.enqueue_response(
        MockHttpResponse::status(200).with_json(
            serde_json::json!({
                "bucket": "verify-put-bad-pk",
                "mode": "tenant_sealed",
                "pubkey": "!!!not-base64!!!",
                "fingerprint_hex": fp_a,
            })
            .to_string(),
        ),
    );
    let resp_bad_pk_err = client
        .put_bucket_datamap_pubkey("verify-put-bad-pk", &pk_a, Some(&fp_a))
        .expect_err("malformed server pubkey must fail closed");
    assert_eq!(resp_bad_pk_err.code, S3nomiErrorCode::AuthFailed);
    assert!(
        cached_bucket_datamap_policy(&srv.endpoint(), "AK_PUTV", "verify-put-bad-pk").is_none()
    );

    // Valid round-trip caches TenantSealed.
    let ok = client
        .put_bucket_datamap_pubkey("verify-put-fp", &pk_a, None)
        .expect("matching server response succeeds");
    assert_eq!(ok.mode, BucketDataMapPolicyMode::TenantSealed);
    assert_eq!(
        cached_bucket_datamap_policy(&srv.endpoint(), "AK_PUTV", "verify-put-fp"),
        Some(BucketDataMapPolicyMode::TenantSealed)
    );

    clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_PUTV");
}

#[test]
fn get_bucket_datamap_policy_does_not_populate_unverified_global_cache() {
    use crate::crypto_v3::derive_tenant_datamap_keypair_v1;
    use crate::s3_client::{
        cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
        BucketDataMapPolicyMode,
    };
    use crate::test_support::mock_s3::TestS3Server;

    let srv = TestS3Server::start();
    srv.create_bucket("unverified-get-sealed");
    srv.create_bucket("unverified-get-interop");

    let client = S3HttpClient::new(srv.endpoint(), "AK_GETC".into(), "SK_GETC".into());
    let kp = derive_tenant_datamap_keypair_v1(&[0x73u8; 32]).unwrap();
    let pk = kp.pubkey_b64().unwrap();
    let fp = kp.fingerprint_hex();

    // Seed bucket policies directly on the mock server without calling PUT via this client.
    let seeder = S3HttpClient::new(srv.endpoint(), "AK_SEED".into(), "SK_SEED".into());
    seeder
        .put_bucket_datamap_pubkey("unverified-get-sealed", &pk, Some(&fp))
        .unwrap();
    seeder
        .put_bucket_datamap_policy(
            "unverified-get-interop",
            BucketDataMapPolicyMode::GatewayInterop,
            None,
            None,
        )
        .unwrap();

    // Raw GET must return the server response without polluting the client's global cache.
    assert_eq!(
        client
            .get_bucket_datamap_policy("unverified-get-sealed")
            .unwrap()
            .mode,
        BucketDataMapPolicyMode::TenantSealed
    );
    assert_eq!(
        client
            .get_bucket_datamap_policy("unverified-get-interop")
            .unwrap()
            .mode,
        BucketDataMapPolicyMode::GatewayInterop
    );
    assert!(
        cached_bucket_datamap_policy(&srv.endpoint(), "AK_GETC", "unverified-get-sealed").is_none()
    );
    assert!(
        cached_bucket_datamap_policy(&srv.endpoint(), "AK_GETC", "unverified-get-interop")
            .is_none()
    );

    clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_SEED");
    clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_GETC");
}

fn datamap_cache_saturation_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

#[test]
fn record_bucket_datamap_policy_evicts_gateway_interop_before_tenant_sealed_at_capacity() {
    let _guard = datamap_cache_saturation_test_lock();
    use crate::s3_client::{
        cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
        record_bucket_datamap_policy, BucketDataMapPolicyMode,
    };

    let ep = "https://evict-policy.test";
    let ak = "AK_EVICT_UNIQUE";
    clear_bucket_datamap_policies_for_client(ep, ak);

    record_bucket_datamap_policy(
        ep,
        ak,
        "sealed-anchor",
        BucketDataMapPolicyMode::TenantSealed,
    );
    record_bucket_datamap_policy(
        ep,
        ak,
        "interop-victim",
        BucketDataMapPolicyMode::GatewayInterop,
    );
    for i in 0..4_100usize {
        let name = format!("sealed-fill-{i}");
        record_bucket_datamap_policy(ep, ak, &name, BucketDataMapPolicyMode::TenantSealed);
    }

    assert_eq!(
        cached_bucket_datamap_policy(ep, ak, "interop-victim"),
        None,
        "gateway_interop entry must be evicted before tenant_sealed entries at capacity"
    );
    assert_eq!(
        cached_bucket_datamap_policy(ep, ak, "sealed-anchor"),
        Some(BucketDataMapPolicyMode::TenantSealed),
        "tenant_sealed anchor must survive bounded eviction without clearing the entire cache"
    );

    clear_bucket_datamap_policies_for_client(ep, ak);
}

#[test]
fn record_bucket_datamap_policy_retains_all_tenant_sealed_anchors_and_refuses_overwrite() {
    let _guard = datamap_cache_saturation_test_lock();
    use crate::s3_client::{
        cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
        record_bucket_datamap_policy, BucketDataMapPolicyMode,
    };

    let ep = "https://sealed-retain.test";
    let ak = "AK_SEALED_RETAIN";
    clear_bucket_datamap_policies_for_client(ep, ak);

    assert!(record_bucket_datamap_policy(
        ep,
        ak,
        "anchor-0",
        BucketDataMapPolicyMode::TenantSealed,
    ));
    assert!(record_bucket_datamap_policy(
        ep,
        ak,
        "non-sealed-drop",
        BucketDataMapPolicyMode::Unconfigured,
    ));
    for i in 1..4_101usize {
        let name = format!("anchor-{i}");
        assert!(record_bucket_datamap_policy(
            ep,
            ak,
            &name,
            BucketDataMapPolicyMode::TenantSealed,
        ));
    }
    assert_eq!(
        cached_bucket_datamap_policy(ep, ak, "non-sealed-drop"),
        None
    );
    for i in 0..4_101usize {
        let name = format!("anchor-{i}");
        assert_eq!(
            cached_bucket_datamap_policy(ep, ak, &name),
            Some(BucketDataMapPolicyMode::TenantSealed),
            "anchor-{i} must never be evicted under cache pressure"
        );
    }
    // Attempting to overwrite a pinned TenantSealed anchor or insert non-sealed when saturated fails.
    assert!(!record_bucket_datamap_policy(
        ep,
        ak,
        "anchor-0",
        BucketDataMapPolicyMode::GatewayInterop,
    ));
    assert!(!record_bucket_datamap_policy(
        ep,
        ak,
        "anchor-0",
        BucketDataMapPolicyMode::Unconfigured,
    ));
    assert_eq!(
        cached_bucket_datamap_policy(ep, ak, "anchor-0"),
        Some(BucketDataMapPolicyMode::TenantSealed)
    );
    assert!(!record_bucket_datamap_policy(
        ep,
        ak,
        "overflow-unconfigured",
        BucketDataMapPolicyMode::Unconfigured,
    ));
    assert_eq!(
        cached_bucket_datamap_policy(ep, ak, "overflow-unconfigured"),
        None
    );

    clear_bucket_datamap_policies_for_client(ep, ak);
}

#[test]
fn record_and_clear_unconfigured_keeps_non_sealed_order_in_sync() {
    let _guard = datamap_cache_saturation_test_lock();
    use crate::s3_client::control_plane::datamap_policy_non_sealed_counts_for_test;
    use crate::s3_client::{
        cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
        clear_bucket_datamap_policy, record_bucket_datamap_policy, BucketDataMapPolicyMode,
    };

    let ep = "https://non-sealed-order.test";
    let ak = "AK_ORDER_SYNC";
    clear_bucket_datamap_policies_for_client(ep, ak);

    // Churn one bucket key repeatedly with record -> clear; stale queue entries must not pile up.
    for _ in 0..500usize {
        assert!(record_bucket_datamap_policy(
            ep,
            ak,
            "churn-bucket",
            BucketDataMapPolicyMode::Unconfigured,
        ));
        clear_bucket_datamap_policy(ep, ak, "churn-bucket");
    }
    assert_eq!(datamap_policy_non_sealed_counts_for_test(ep, ak), (0, 0));

    // Promote Unconfigured -> TenantSealed and confirm non_sealed_order is pruned atomically.
    assert!(record_bucket_datamap_policy(
        ep,
        ak,
        "promote-bucket",
        BucketDataMapPolicyMode::Unconfigured,
    ));
    assert_eq!(datamap_policy_non_sealed_counts_for_test(ep, ak), (1, 1));
    assert!(record_bucket_datamap_policy(
        ep,
        ak,
        "promote-bucket",
        BucketDataMapPolicyMode::TenantSealed,
    ));
    assert_eq!(datamap_policy_non_sealed_counts_for_test(ep, ak), (0, 0));

    // Confirm clear_bucket_datamap_policy never removes a TenantSealed anchor.
    clear_bucket_datamap_policy(ep, ak, "promote-bucket");
    assert_eq!(
        cached_bucket_datamap_policy(ep, ak, "promote-bucket"),
        Some(BucketDataMapPolicyMode::TenantSealed)
    );

    clear_bucket_datamap_policies_for_client(ep, ak);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn policy_aware_client_omits_datamap_pubkey_after_gateway_interop_is_cached() {
    use crate::s3_client::{
        clear_bucket_datamap_policies_for_client, record_bucket_datamap_policy,
        BucketDataMapPolicyMode,
    };
    use crate::test_support::mock_s3::{MockBucketDataMapPolicy, TestS3Server};

    let srv = TestS3Server::start();
    srv.create_bucket("interop-late");
    srv.with_store(|st| {
        st.bucket_datamap_policies.insert(
            "interop-late".to_string(),
            MockBucketDataMapPolicy::GatewayInterop,
        );
    });
    let master_key = [0x86u8; 32];
    // Construct policy-aware client BEFORE GatewayInterop is recorded in the local cache.
    let client = S3HttpClient::new(srv.endpoint(), "AK_LATE_INT".into(), "SK_LATE_INT".into())
        .with_cached_datamap_pubkey_for_bucket("interop-late", &master_key)
        .expect("policy-aware client construction");
    assert!(client.datamap_pubkey().is_some());

    // Now record GatewayInterop into the cache after cloning/constructing the client.
    assert!(record_bucket_datamap_policy(
        &srv.endpoint(),
        "AK_LATE_INT",
        "interop-late",
        BucketDataMapPolicyMode::GatewayInterop,
    ));

    client
        .put_object(
            "interop-late",
            "obj.bin",
            b"unsealed-body".as_slice(),
            false,
        )
        .expect("put_object must omit pubkey once GatewayInterop is cached");
    let upload_id = client
        .create_multipart_upload("interop-late", "mp.bin")
        .expect("create_multipart_upload must omit pubkey once GatewayInterop is cached");
    assert!(!upload_id.is_empty());
    client
        .copy_object(
            "interop-late",
            "obj.bin",
            "interop-late",
            "obj-copy.bin",
            master_key,
        )
        .expect("unsealed copy_object must omit pubkey once GatewayInterop is cached");

    let reqs = srv.recorded_requests();
    let put_req = reqs
        .iter()
        .find(|r| r.method == "PUT" && r.path == "/interop-late/obj.bin")
        .expect("PUT recorded");
    let mp_req = reqs
        .iter()
        .find(|r| r.method == "POST" && r.path == "/interop-late/mp.bin")
        .expect("CreateMultipartUpload recorded");
    let cp_req = reqs
        .iter()
        .find(|r| r.method == "PUT" && r.path == "/interop-late/obj-copy.bin")
        .expect("CopyObject recorded");
    assert!(put_req.header(DATAMAP_PUBKEY_HEADER).is_none());
    assert!(mp_req.header(DATAMAP_PUBKEY_HEADER).is_none());
    assert!(cp_req.header(DATAMAP_PUBKEY_HEADER).is_none());

    clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_LATE_INT");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn copy_object_on_tenant_sealed_source_fails_closed_on_409_without_stripping_pubkey() {
    use crate::crypto_v3::{
        derive_object_path_bind_tag_hex, derive_tenant_datamap_keypair_v1,
        seal_single_chunk_v3_in_place, seal_tenant_datamap_v1, ENVELOPE_HEADER_LEN,
    };
    use crate::test_support::mock_s3::{MockBucketDataMapPolicy, TestS3Server};

    let srv = TestS3Server::start();
    srv.create_bucket("sealed-cp409-src");
    srv.create_bucket("sealed-cp409-dst");

    let master_key = [0x85u8; 32];
    let kp = derive_tenant_datamap_keypair_v1(&master_key).unwrap();
    let pk_b64 = kp.pubkey_b64().unwrap();

    let mut wire_bytes = b"tenant-sealed copy_object 409 regression payload".to_vec();
    seal_single_chunk_v3_in_place(&mut wire_bytes, master_key).unwrap();
    let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
    hdr32.copy_from_slice(&wire_bytes[..ENVELOPE_HEADER_LEN]);
    let src_bind =
        derive_object_path_bind_tag_hex(&master_key, "sealed-cp409-src", "src.bin", &hdr32);
    let (dm, chunks) =
        self_encryption::encrypt(bytes::Bytes::from(wire_bytes.clone())).expect("self_encrypt");
    let dm_json = serde_json::to_string(&dm).unwrap();
    let sealed_dm = seal_tenant_datamap_v1(kp.pubkey(), &dm_json).unwrap();
    let sealed_uri = format!("autonomi-sealed://{}", sealed_dm.as_str());

    srv.with_store(|st| {
        for chunk in chunks {
            let addr = self_encryption::hash::content_hash(&chunk.content).0;
            st.blind_chunks
                .insert(hex::encode(addr), chunk.content.to_vec());
        }
        let mut obj = crate::test_support::mock_s3::StoredMockObject::new(
            "src.bin",
            wire_bytes.clone(),
            sealed_uri,
        );
        obj.standalone = true;
        obj.s3n_bind = Some(src_bind);
        st.objects
            .insert(("sealed-cp409-src".to_string(), "src.bin".to_string()), obj);
        // Existing destination bucket has an incompatible policy / triggers 409 conflict on COPY.
        st.bucket_datamap_policies.insert(
            "sealed-cp409-dst".to_string(),
            MockBucketDataMapPolicy::GatewayInterop,
        );
    });
    let client = S3HttpClient::new(srv.endpoint(), "AK_CP409".into(), "SK_CP409".into())
        .with_datamap_pubkey(Some(pk_b64));

    let err = client
        .copy_object(
            "sealed-cp409-src",
            "src.bin",
            "sealed-cp409-dst",
            "dst.bin",
            master_key,
        )
        .expect_err("copy_object from sealed source into incompatible dst must fail closed");
    assert_eq!(err.code, crate::errors::S3nomiErrorCode::AlreadyExists);

    let puts: Vec<_> = srv
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "PUT" && r.path == "/sealed-cp409-dst/dst.bin")
        .collect();
    assert_eq!(
        puts.len(),
        1,
        "sealed copy_object must NOT retry without x-s3nomi-datamap-pubkey"
    );
    assert!(puts[0].header(DATAMAP_PUBKEY_HEADER).is_some());
    assert_eq!(
        cached_bucket_datamap_policy(&srv.endpoint(), "AK_CP409", "sealed-cp409-dst"),
        None
    );

    clear_bucket_datamap_policies_for_client(&srv.endpoint(), "AK_CP409");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn copy_object_on_tenant_sealed_source_unseals_via_blind_chunks_and_attaches_destination_pubkey() {
    use crate::crypto_v3::{
        derive_object_path_bind_tag_hex, derive_tenant_datamap_keypair_v1,
        seal_single_chunk_v3_in_place, seal_tenant_datamap_v1, ENVELOPE_HEADER_LEN,
    };
    use crate::test_support::mock_s3::TestS3Server;

    let srv = TestS3Server::start();
    srv.create_bucket("sealed-copy-src");
    srv.create_bucket("sealed-copy-dst");

    let master_key = [0x84u8; 32];
    let kp = derive_tenant_datamap_keypair_v1(&master_key).unwrap();
    let pk_b64 = kp.pubkey_b64().unwrap();

    // Build a valid S3N\x03 ciphertext object and self-encrypt it into blind chunks.
    let mut wire_bytes = b"tenant-sealed copy_object payload".to_vec();
    seal_single_chunk_v3_in_place(&mut wire_bytes, master_key).unwrap();
    let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
    hdr32.copy_from_slice(&wire_bytes[..ENVELOPE_HEADER_LEN]);
    let src_bind =
        derive_object_path_bind_tag_hex(&master_key, "sealed-copy-src", "src.bin", &hdr32);
    let expected_dst_bind =
        derive_object_path_bind_tag_hex(&master_key, "sealed-copy-dst", "dst.bin", &hdr32);

    let (dm, chunks) =
        self_encryption::encrypt(bytes::Bytes::from(wire_bytes.clone())).expect("self_encrypt");
    let dm_json = serde_json::to_string(&dm).unwrap();
    let sealed_dm = seal_tenant_datamap_v1(kp.pubkey(), &dm_json).unwrap();
    let sealed_uri = format!("autonomi-sealed://{}", sealed_dm.as_str());

    srv.with_store(|st| {
        for chunk in chunks {
            let addr = self_encryption::hash::content_hash(&chunk.content).0;
            st.blind_chunks
                .insert(hex::encode(addr), chunk.content.to_vec());
        }
        let mut obj = crate::test_support::mock_s3::StoredMockObject::new(
            "src.bin",
            wire_bytes.clone(),
            sealed_uri,
        );
        obj.standalone = true;
        obj.s3n_bind = Some(src_bind.clone());
        obj.user_metadata
            .insert("x-amz-meta-custom".to_string(), "keep-me".to_string());
        st.objects
            .insert(("sealed-copy-src".to_string(), "src.bin".to_string()), obj);
    });

    let client = S3HttpClient::new(srv.endpoint(), "AK_CP".into(), "SK_CP".into())
        .with_datamap_pubkey(Some(pk_b64.clone()));
    let copied = client
        .copy_object(
            "sealed-copy-src",
            "src.bin",
            "sealed-copy-dst",
            "dst.bin",
            master_key,
        )
        .expect("copy_object on tenant_sealed source succeeds via blind chunks");
    assert_eq!(copied.s3n_bind.as_deref(), Some(expected_dst_bind.as_str()));

    let reqs = srv.recorded_requests();
    assert!(
        !reqs
            .iter()
            .any(|r| r.method == "GET" && r.path == "/sealed-copy-src/src.bin"),
        "copy_object must NOT call GetObject on a tenant_sealed source"
    );
    assert!(
        reqs.iter()
            .any(|r| r.method == "GET" && r.path.starts_with("/_s3nomi/chunks/")),
        "copy_object must read the S3N\\x03 header via blind /_s3nomi/chunks"
    );
    let put_req = reqs
        .iter()
        .find(|r| r.method == "PUT" && r.path == "/sealed-copy-dst/dst.bin")
        .expect("PUT CopyObject request recorded");
    assert_eq!(
        put_req.header(DATAMAP_PUBKEY_HEADER),
        Some(pk_b64.as_str()),
        "CopyObject PUT must carry x-s3nomi-datamap-pubkey"
    );
    assert_eq!(
        put_req.header("x-amz-meta-s3n-bind"),
        Some(expected_dst_bind.as_str())
    );
}

#[test]
fn codeless_json_not_found_error_omits_empty_code_parens_and_parses_none() {
    use crate::errors::S3nomiErrorCode;
    use crate::oob_read::is_blind_chunks_endpoint_unsupported;
    use crate::s3_client::parse_structured_http_error_prefix;
    use crate::session_core::vault_auth::is_datamap_policy_bucket_not_found_404;
    use crate::test_support::mock_s3::{MockHttpResponse, TestS3Server};

    let srv = TestS3Server::start();
    let client = S3HttpClient::new(srv.endpoint(), "AK_CODELESS".into(), "SK_CODELESS".into());
    let xorname_hex = hex::encode([0x55u8; 32]);

    // 1. Codeless JSON 404 (e.g. reverse proxy or gateway returning {"error":"not found"})
    //    must omit empty "()" so the prefix parses as Some((404, None)).
    srv.enqueue_response(MockHttpResponse::status(404).with_json(r#"{"error":"not found"}"#));
    let codeless_err = client
        .fetch_encrypted_autonomi_chunk(&xorname_hex)
        .expect_err("codeless JSON 404 must fail with NotFound");
    assert_eq!(codeless_err.code, S3nomiErrorCode::NotFound);
    assert!(
        !codeless_err.message.contains("()"),
        "codeless JSON error must not emit empty parens: {}",
        codeless_err.message
    );
    assert_eq!(
        parse_structured_http_error_prefix(&codeless_err.message),
        Some((404, None))
    );
    assert!(is_blind_chunks_endpoint_unsupported(&codeless_err));
    assert!(is_datamap_policy_bucket_not_found_404(&codeless_err));

    // 2. Structured JSON 404 with {"code":"ChunkNotFound",...} must preserve the code and be
    //    rejected by both endpoint-unsupported and bucket-not-found helpers.
    srv.enqueue_response(
        MockHttpResponse::status(404)
            .with_json(r#"{"code":"ChunkNotFound","error":"chunk absent"}"#),
    );
    let coded_err = client
        .fetch_encrypted_autonomi_chunk(&xorname_hex)
        .expect_err("ChunkNotFound JSON 404 must fail with NotFound");
    assert_eq!(coded_err.code, S3nomiErrorCode::NotFound);
    assert_eq!(
        parse_structured_http_error_prefix(&coded_err.message),
        Some((404, Some("ChunkNotFound")))
    );
    assert!(!is_blind_chunks_endpoint_unsupported(&coded_err));
    assert!(!is_datamap_policy_bucket_not_found_404(&coded_err));
}

#[test]
fn parses_valid_active_and_all_clear_maintenance_headers() {
    use crate::api::client::config::MaintenanceWindowState;

    let active = parse_maintenance_header_value(
        "active;id=maint-2026-01;rev=3;start=2026-05-01T02:00:00Z;end=2026-05-01T04:00:00Z;backup_manifests=true",
    )
    .expect("valid active maintenance header must parse");
    assert_eq!(active.state, MaintenanceWindowState::Active);
    assert_eq!(active.notice_id, "maint-2026-01");
    assert_eq!(active.revision, 3);
    assert_eq!(active.starts_at_zulu, "2026-05-01T02:00:00Z");
    assert_eq!(active.ends_at_zulu, "2026-05-01T04:00:00Z");
    assert!(active.backup_manifests_reminder);
    assert!(active.summary.contains("2026-05-01T02:00:00Z"));
    assert!(active.summary.contains("2026-05-01T04:00:00Z"));
    assert!(active
        .manifest_backup_guidance
        .contains(".s3nomi-manifest.v3"));

    let cleared = parse_maintenance_header_value(
        "all_clear;id=maint-2026-01;rev=4;cleared=2026-05-01T04:12:30Z",
    )
    .expect("valid all_clear maintenance header must parse");
    assert_eq!(cleared.state, MaintenanceWindowState::AllClear);
    assert_eq!(cleared.notice_id, "maint-2026-01");
    assert_eq!(cleared.revision, 4);
    assert_eq!(
        cleared.cleared_at_zulu.as_deref(),
        Some("2026-05-01T04:12:30Z")
    );
    assert!(!cleared.backup_manifests_reminder);
}

#[test]
fn rejects_malformed_non_zulu_and_control_char_maintenance_headers() {
    let invalid_headers = [
        "",
        "pending;id=m1;rev=1;start=2026-05-01T02:00:00Z;end=2026-05-01T04:00:00Z",
        "active;id=m1;rev=0;start=2026-05-01T02:00:00Z;end=2026-05-01T04:00:00Z",
        "active;id=m1;rev=1;start=2026-05-01T02:00:00+00:00;end=2026-05-01T04:00:00Z",
        "active;id=m1;rev=1;start=2026-05-01T02:00:00.000Z;end=2026-05-01T04:00:00Z",
        "active;id=m1;rev=1;start=2026-02-30T02:00:00Z;end=2026-03-01T04:00:00Z",
        "active;id=m1;rev=1;start=2026-05-01T04:00:00Z;end=2026-05-01T04:00:00Z",
        "active;id=m1;rev=1;start=2026-05-01T05:00:00Z;end=2026-05-01T04:00:00Z",
        "active;id=bad/id;rev=1;start=2026-05-01T02:00:00Z;end=2026-05-01T04:00:00Z",
        "active;id=m1;rev=1;rev=2;start=2026-05-01T02:00:00Z;end=2026-05-01T04:00:00Z",
        "active;id=m1;rev=1;start=2026-05-01T02:00:00Z;end=2026-05-01T04:00:00Z;backup_manifests=maybe",
        "active;id=m1\x1b[31m;rev=1;start=2026-05-01T02:00:00Z;end=2026-05-01T04:00:00Z",
        "all_clear;id=m1;rev=2;cleared=2026-05-01T04:00:00+02:00",
        "all_clear;id=m1;rev=2;cleared=not-a-timestamp",
        "active;id=m1;rev=1;start=2026-05-01T02:00:00Z;end=2026-05-01T04:00:00Z;\u{202e}",
    ];
    for raw in invalid_headers {
        assert!(
            parse_maintenance_header_value(raw).is_none(),
            "expected header to be rejected: {raw:?}"
        );
    }
    let oversized = format!(
        "active;id={};rev=1;start=2026-05-01T02:00:00Z;end=2026-05-01T04:00:00Z",
        "a".repeat(600)
    );
    assert!(parse_maintenance_header_value(&oversized).is_none());
}

#[test]
fn sanitizes_control_and_bidi_characters_in_maintenance_json_payload() {
    use crate::api::client::config::{MaintenanceWindowState, MaintenanceWindowStatus};

    let dirty = MaintenanceWindowStatus {
        state: MaintenanceWindowState::Active,
        notice_id: "maint_clean_1".to_string(),
        revision: 2,
        starts_at_zulu: "2026-06-01T00:00:00Z".to_string(),
        ends_at_zulu: "2026-06-01T02:00:00Z".to_string(),
        announced_at_zulu: "2026-05-31T12:00:00Z".to_string(),
        cleared_at_zulu: Some("2026-06-01T02:30:00Z".to_string()),
        reason_code: "os_kernel_upgrade\x1b[31m\n".to_string(),
        operator_note: Some("Kernel\u{202e}reboot\r\nnow".to_string()),
        summary: "Window\x1b]0;evil\x07 summary".to_string(),
        backup_manifests_reminder: false,
        manifest_backup_guidance: String::new(),
    };

    let clean = sanitize_maintenance_status(dirty).expect("valid sanitized status");
    assert_eq!(clean.state, MaintenanceWindowState::Active);
    assert_eq!(clean.cleared_at_zulu, None);
    assert!(clean.backup_manifests_reminder);
    assert!(!clean.reason_code.contains('\x1b'));
    assert!(!clean.reason_code.contains('\n'));
    assert!(clean
        .operator_note
        .as_deref()
        .is_some_and(|n| !n.contains('\u{202e}') && !n.contains('\r') && !n.contains('\n')));
    assert!(!clean.summary.contains('\x1b'));
    assert!(!clean.summary.contains('\x07'));
    assert!(clean
        .manifest_backup_guidance
        .contains(".s3nomi-manifest.v3"));
}

#[test]
fn endpoint_origin_normalization_shares_maintenance_state_across_paths_and_default_ports() {
    let ep_a = "https://maint-origin-a.example.test:443/bucket/path?query=1";
    let ep_b = "HTTPS://MAINT-ORIGIN-A.EXAMPLE.TEST/";
    let ep_c = "https://maint-origin-a.example.test";
    clear_maintenance_status_for_endpoint(ep_c);

    assert_eq!(
        normalize_maintenance_endpoint_origin(ep_a).as_deref(),
        Some("https://maint-origin-a.example.test")
    );
    assert_eq!(
        normalize_maintenance_endpoint_origin(ep_b).as_deref(),
        Some("https://maint-origin-a.example.test")
    );

    let mut hdrs = http::HeaderMap::new();
    hdrs.insert(
        MAINTENANCE_HEADER,
        http::HeaderValue::from_static(
            "active;id=norm-1;rev=1;start=2026-06-01T00:00:00Z;end=2026-06-01T02:00:00Z;backup_manifests=true",
        ),
    );
    assert!(record_maintenance_header_for_endpoint(ep_a, &hdrs));
    let observed = get_maintenance_status_for_endpoint(ep_b)
        .expect("normalized origin must share maintenance state");
    assert_eq!(observed.notice_id, "norm-1");
    clear_maintenance_status_for_endpoint(ep_c);
}

#[test]
fn passive_maintenance_header_updates_cache_and_preserves_rich_json_fields() {
    use crate::api::client::config::MaintenanceWindowState;

    let endpoint = "https://maint-merge.example.test";
    clear_maintenance_status_for_endpoint(endpoint);

    // 1. Passive header arrives first and populates synthesized summary immediately.
    let mut hdrs = http::HeaderMap::new();
    hdrs.insert(
        MAINTENANCE_HEADER,
        http::HeaderValue::from_static(
            "active;id=merge-1;rev=1;start=2026-06-01T01:00:00Z;end=2026-06-01T03:00:00Z;backup_manifests=true",
        ),
    );
    assert!(record_maintenance_header_for_endpoint(endpoint, &hdrs));
    let from_hdr = get_maintenance_status_for_endpoint(endpoint).expect("cached from header");
    assert_eq!(from_hdr.state, MaintenanceWindowState::Active);
    assert_eq!(from_hdr.operator_note, None);

    // 2. Full JSON at the same (notice_id, revision) enriches the cached entry.
    let json_bytes = serde_json::json!({
        "maintenance": {
            "state": "active",
            "notice_id": "merge-1",
            "revision": 1,
            "starts_at_zulu": "2026-06-01T01:00:00Z",
            "ends_at_zulu": "2026-06-01T03:00:00Z",
            "announced_at_zulu": "2026-05-31T20:00:00Z",
            "cleared_at_zulu": null,
            "reason_code": "os_kernel_upgrade",
            "operator_note": "Scheduled kernel security reboot",
            "backup_manifests_reminder": true,
            "summary": "Scheduled OS kernel upgrade window",
            "manifest_backup_guidance": "Export .s3nomi-manifest.v3 offline before reboot."
        }
    })
    .to_string()
    .into_bytes();
    let parsed = parse_maintenance_json_response(&json_bytes)
        .expect("parse json")
        .expect("active json");
    assert!(record_maintenance_status_for_endpoint(endpoint, parsed));

    // 3. Subsequent terse passive header at the same revision preserves rich JSON metadata.
    assert!(record_maintenance_header_for_endpoint(endpoint, &hdrs));
    let preserved = get_maintenance_status_for_endpoint(endpoint).expect("cached rich json");
    assert_eq!(preserved.reason_code, "os_kernel_upgrade");
    assert_eq!(
        preserved.operator_note.as_deref(),
        Some("Scheduled kernel security reboot")
    );
    assert_eq!(preserved.summary, "Scheduled OS kernel upgrade window");
    assert_eq!(preserved.announced_at_zulu, "2026-05-31T20:00:00Z");

    clear_maintenance_status_for_endpoint(endpoint);
}

#[test]
fn active_maintenance_survives_clock_overrun_proxy_outages_null_json_and_ack_until_all_clear() {
    use crate::api::client::config::MaintenanceWindowState;
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    let mode = std::sync::Arc::new(std::sync::Mutex::new("active_header"));
    let mode_h = mode.clone();
    let srv = TestS3Server::with_hook(move |req, _| {
        let cur = *mode_h.lock().expect("mode lock");
        if req.method == "GET" && req.path == "/_s3nomi/maintenance" {
            return match cur {
                "null_json" => HookAction::Respond(
                    MockHttpResponse::status(200).with_json(r#"{"maintenance": null}"#),
                ),
                "outage_502" => HookAction::Respond(
                    MockHttpResponse::status(502)
                        .with_header("Content-Type", "text/html")
                        .with_body(b"<html>502 Bad Gateway</html>".to_vec()),
                ),
                "all_clear_json" => HookAction::Respond(
                    MockHttpResponse::status(200).with_json(
                        serde_json::json!({
                            "maintenance": {
                                "state": "all_clear",
                                "notice_id": "sticky-1",
                                "revision": 3,
                                "starts_at_zulu": "2020-01-01T00:00:00Z",
                                "ends_at_zulu": "2020-01-01T02:00:00Z",
                                "announced_at_zulu": "2019-12-31T12:00:00Z",
                                "cleared_at_zulu": "2020-01-01T02:15:00Z",
                                "reason_code": "scheduled_maintenance",
                                "backup_manifests_reminder": false,
                                "summary": "Maintenance complete",
                                "manifest_backup_guidance": ""
                            }
                        })
                        .to_string(),
                    ),
                ),
                _ => HookAction::Respond(MockHttpResponse::status(404).with_text("not found")),
            };
        }
        if req.method == "POST" && req.path == "/_s3nomi/notices/sticky-1/ack" {
            return HookAction::Respond(
                MockHttpResponse::status(200).with_json(r#"{"status":"ok"}"#),
            );
        }
        if req.method == "GET" && req.path == "/" {
            return match cur {
                "active_header" => HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_body(
                            b"<ListAllMyBucketsResult><Owner><ID>t1</ID></Owner><Buckets/></ListAllMyBucketsResult>"
                                .to_vec(),
                        )
                        .with_header(
                            MAINTENANCE_HEADER,
                            "active;id=sticky-1;rev=2;start=2020-01-01T00:00:00Z;end=2020-01-01T02:00:00Z;backup_manifests=true",
                        ),
                ),
                "outage_502" => HookAction::Respond(
                    MockHttpResponse::status(502)
                        .with_header("Content-Type", "text/html")
                        .with_body(b"<html>Bad Gateway</html>".to_vec()),
                ),
                "stale_all_clear_lower_rev" => HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_body(
                            b"<ListAllMyBucketsResult><Owner><ID>t1</ID></Owner><Buckets/></ListAllMyBucketsResult>"
                                .to_vec(),
                        )
                        .with_header(
                            MAINTENANCE_HEADER,
                            "all_clear;id=sticky-1;rev=1;cleared=2020-01-01T01:00:00Z",
                        ),
                ),
                "mismatched_all_clear_same_rev" => HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_body(
                            b"<ListAllMyBucketsResult><Owner><ID>t1</ID></Owner><Buckets/></ListAllMyBucketsResult>"
                                .to_vec(),
                        )
                        .with_header(
                            MAINTENANCE_HEADER,
                            "all_clear;id=other-notice;rev=2;cleared=2020-01-01T02:10:00Z",
                        ),
                ),
                "stale_active_after_clear" => HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_body(
                            b"<ListAllMyBucketsResult><Owner><ID>t1</ID></Owner><Buckets/></ListAllMyBucketsResult>"
                                .to_vec(),
                        )
                        .with_header(
                            MAINTENANCE_HEADER,
                            "active;id=sticky-1;rev=2;start=2020-01-01T00:00:00Z;end=2020-01-01T02:00:00Z;backup_manifests=true",
                        ),
                ),
                "reannounced_active" => HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_body(
                            b"<ListAllMyBucketsResult><Owner><ID>t1</ID></Owner><Buckets/></ListAllMyBucketsResult>"
                                .to_vec(),
                        )
                        .with_header(
                            MAINTENANCE_HEADER,
                            "active;id=sticky-2;rev=4;start=2026-07-01T00:00:00Z;end=2026-07-01T01:00:00Z;backup_manifests=true",
                        ),
                ),
                _ => HookAction::Delegate,
            };
        }
        HookAction::Delegate
    });

    let client = S3HttpClient::new(srv.endpoint(), "AK_ST".into(), "SK_ST".into());
    clear_maintenance_status_for_endpoint(&srv.endpoint());

    // Initial passive header uses a 2020 past window (proves clock overrun never auto-expires).
    client.list_buckets().expect("initial list_buckets");
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::Active)
    );

    // Proxy 502 HTML page with missing header must keep Active intact.
    *mode.lock().expect("mode lock") = "outage_502";
    assert!(client.list_buckets().is_err());
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::Active)
    );

    // Explicit null JSON payload must NOT clear an already-Active maintenance window.
    *mode.lock().expect("mode lock") = "null_json";
    assert!(client
        .fetch_maintenance_status()
        .expect("null ok")
        .is_none());
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::Active)
    );

    // Tenant ack with matching maintenance notice_id must NOT clear Active.
    client
        .acknowledge_account_notice("sticky-1")
        .expect("ack succeeds");
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::Active)
    );

    // Stale lower-revision all_clear must be ignored.
    *mode.lock().expect("mode lock") = "stale_all_clear_lower_rev";
    client.list_buckets().expect("stale lower rev");
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::Active)
    );

    // Equal-revision all_clear with mismatched notice_id must be ignored.
    *mode.lock().expect("mode lock") = "mismatched_all_clear_same_rev";
    client.list_buckets().expect("mismatched notice_id");
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::Active)
    );

    // Explicit all_clear at revision >= cached clears deterministically.
    *mode.lock().expect("mode lock") = "all_clear_json";
    let cleared = client
        .fetch_maintenance_status()
        .expect("fetch all_clear")
        .expect("all_clear payload");
    assert_eq!(cleared.state, MaintenanceWindowState::AllClear);
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::AllClear)
    );

    // Stale lower-revision active header must NOT reopen AllClear.
    *mode.lock().expect("mode lock") = "stale_active_after_clear";
    client.list_buckets().expect("stale active");
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::AllClear)
    );

    // Newer revision active header transitions cleanly back to Active.
    *mode.lock().expect("mode lock") = "reannounced_active";
    client.list_buckets().expect("reannounced active");
    let reopened = client.maintenance_window_status().expect("reopened");
    assert_eq!(reopened.state, MaintenanceWindowState::Active);
    assert_eq!(reopened.notice_id, "sticky-2");
    assert_eq!(reopened.revision, 4);

    clear_maintenance_status_for_endpoint(&srv.endpoint());
}

#[test]
fn gateway_error_503_falls_back_to_unauthenticated_maintenance_endpoint() {
    use crate::api::client::config::MaintenanceWindowState;
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    let srv = TestS3Server::with_hook(|req, _| {
        if req.method == "GET" && req.path == "/_s3nomi/maintenance" {
            return HookAction::Respond(
                MockHttpResponse::status(200).with_json(
                    serde_json::json!({
                        "maintenance": {
                            "state": "active",
                            "notice_id": "caddy-static-1",
                            "revision": 5,
                            "starts_at_zulu": "2026-08-01T01:00:00Z",
                            "ends_at_zulu": "2026-08-01T02:00:00Z",
                            "announced_at_zulu": "2026-07-31T23:00:00Z",
                            "cleared_at_zulu": null,
                            "reason_code": "emergency_maintenance",
                            "backup_manifests_reminder": true,
                            "summary": "Gateway restarting for emergency security patch",
                            "manifest_backup_guidance": "Use offline manifest backups during downtime."
                        }
                    })
                    .to_string(),
                ),
            );
        }
        if req.method == "GET" && req.path == "/" {
            return HookAction::Respond(
                MockHttpResponse::status(503)
                    .with_header("Content-Type", "text/html")
                    .with_body(b"<html>Service Unavailable</html>".to_vec()),
            );
        }
        HookAction::Delegate
    });

    clear_maintenance_status_for_endpoint(&srv.endpoint());
    let client = S3HttpClient::new(srv.endpoint(), "AK_FB".into(), "SK_FB".into());
    assert!(client.list_buckets().is_err());

    let cached = client
        .maintenance_window_status()
        .expect("503 fallback must populate active maintenance status");
    assert_eq!(cached.state, MaintenanceWindowState::Active);
    assert_eq!(cached.notice_id, "caddy-static-1");
    assert_eq!(cached.revision, 5);

    let reqs = srv.recorded_requests();
    let maint_req = reqs
        .iter()
        .find(|r| r.path == "/_s3nomi/maintenance")
        .expect("expected fallback GET /_s3nomi/maintenance request");
    assert_eq!(
        maint_req.header("cache-control"),
        Some("no-store"),
        "maintenance probe must bypass caches"
    );
    assert!(
        maint_req.header("authorization").is_none(),
        "maintenance probe must remain unauthenticated"
    );

    clear_maintenance_status_for_endpoint(&srv.endpoint());
}

#[test]
fn public_maintenance_fetch_handles_legacy_404_blocks_redirects_and_caps_oversized_bodies() {
    use crate::api::client::config::MaintenanceWindowState;
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    let mode = std::sync::Arc::new(std::sync::Mutex::new("legacy_404"));
    let mode_h = mode.clone();
    let srv = TestS3Server::with_hook(move |req, _| {
        if req.method == "GET" && req.path == "/_s3nomi/maintenance" {
            return match *mode_h.lock().expect("mode lock") {
                "legacy_404" => {
                    HookAction::Respond(MockHttpResponse::status(404).with_text("nope"))
                }
                "legacy_405" => HookAction::Respond(
                    MockHttpResponse::status(405).with_text("method not allowed"),
                ),
                "redirect_302" => HookAction::Respond(
                    MockHttpResponse::status(302)
                        .with_header("Location", "http://127.0.0.1:9/evil")
                        .with_header(
                            MAINTENANCE_HEADER,
                            "all_clear;id=cap-1;rev=99;cleared=2026-08-01T02:00:00Z",
                        ),
                ),
                "oversized" => HookAction::Respond(
                    MockHttpResponse::status(200)
                        .with_header("Content-Type", "application/json")
                        .with_body(vec![b'a'; (MAX_MAINTENANCE_RESPONSE_BYTES as usize) + 64]),
                ),
                _ => HookAction::Delegate,
            };
        }
        if req.method == "GET"
            && req.path == "/"
            && *mode_h.lock().expect("mode lock") == "redirect_302"
        {
            return HookAction::Respond(
                MockHttpResponse::status(302)
                    .with_header("Location", "http://127.0.0.1:9/evil")
                    .with_header(
                        MAINTENANCE_HEADER,
                        "all_clear;id=cap-1;rev=99;cleared=2026-08-01T02:00:00Z",
                    ),
            );
        }
        HookAction::Delegate
    });

    clear_maintenance_status_for_endpoint(&srv.endpoint());
    let client = S3HttpClient::new(srv.endpoint(), "AK_CAP".into(), "SK_CAP".into());

    // Pre-seed Active and verify 404 and 405 return Ok(None) without clearing it.
    let mut hdrs = http::HeaderMap::new();
    hdrs.insert(
        MAINTENANCE_HEADER,
        http::HeaderValue::from_static(
            "active;id=cap-1;rev=1;start=2026-08-01T00:00:00Z;end=2026-08-01T01:00:00Z;backup_manifests=true",
        ),
    );
    assert!(record_maintenance_header_for_endpoint(
        &srv.endpoint(),
        &hdrs
    ));
    assert!(client.fetch_maintenance_status().expect("404 ok").is_none());
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::Active)
    );

    *mode.lock().expect("mode lock") = "legacy_405";
    assert!(client.fetch_maintenance_status().expect("405 ok").is_none());
    assert_eq!(
        client.maintenance_window_status().map(|s| s.state),
        Some(MaintenanceWindowState::Active)
    );

    use crate::errors::S3nomiErrorCode;
    *mode.lock().expect("mode lock") = "redirect_302";
    let redir_err = client
        .fetch_maintenance_status()
        .expect_err("redirect must be blocked");
    assert_eq!(redir_err.code, S3nomiErrorCode::InvalidEndpoint);
    let after_maint_redir = client
        .maintenance_window_status()
        .expect("redirect header must not clear active state");
    assert_eq!(after_maint_redir.state, MaintenanceWindowState::Active);
    assert_eq!(after_maint_redir.notice_id, "cap-1");
    assert_eq!(after_maint_redir.revision, 1);

    // Rejected 302 redirect on an S3 request through execute_with_retry must also ignore header.
    assert!(client.list_buckets().is_err());
    let after_s3_redir = client
        .maintenance_window_status()
        .expect("S3 redirect header must not clear active state");
    assert_eq!(after_s3_redir.state, MaintenanceWindowState::Active);
    assert_eq!(after_s3_redir.notice_id, "cap-1");
    assert_eq!(after_s3_redir.revision, 1);

    *mode.lock().expect("mode lock") = "oversized";
    let cap_err = client
        .fetch_maintenance_status()
        .expect_err("oversized body must fail");
    assert_eq!(cap_err.code, S3nomiErrorCode::ObjectTooLargeForBuffer);

    clear_maintenance_status_for_endpoint(&srv.endpoint());
}

#[test]
fn duplicate_maintenance_headers_fail_closed_and_preserve_cached_active_state() {
    use crate::api::client::config::MaintenanceWindowState;

    let endpoint = "https://maint-dup.example.test";
    clear_maintenance_status_for_endpoint(endpoint);

    let mut seed_hdrs = http::HeaderMap::new();
    seed_hdrs.insert(
        MAINTENANCE_HEADER,
        http::HeaderValue::from_static(
            "active;id=dup-1;rev=1;start=2026-08-01T00:00:00Z;end=2026-08-01T01:00:00Z;backup_manifests=true",
        ),
    );
    assert!(record_maintenance_header_for_endpoint(endpoint, &seed_hdrs));

    let mut dup_hdrs = http::HeaderMap::new();
    dup_hdrs.append(
        MAINTENANCE_HEADER,
        http::HeaderValue::from_static("all_clear;id=dup-1;rev=99;cleared=2026-08-01T02:00:00Z"),
    );
    dup_hdrs.append(
        MAINTENANCE_HEADER,
        http::HeaderValue::from_static(
            "active;id=dup-2;rev=1;start=2026-08-01T00:00:00Z;end=2026-08-01T01:00:00Z;backup_manifests=true",
        ),
    );
    assert!(
        !record_maintenance_header_for_endpoint(endpoint, &dup_hdrs),
        "duplicate maintenance headers must fail closed"
    );
    let preserved = get_maintenance_status_for_endpoint(endpoint).expect("active state preserved");
    assert_eq!(preserved.state, MaintenanceWindowState::Active);
    assert_eq!(preserved.notice_id, "dup-1");
    assert_eq!(preserved.revision, 1);

    let empty_endpoint = "https://maint-dup-empty.example.test";
    clear_maintenance_status_for_endpoint(empty_endpoint);
    assert!(!record_maintenance_header_for_endpoint(
        empty_endpoint,
        &dup_hdrs
    ));
    assert!(get_maintenance_status_for_endpoint(empty_endpoint).is_none());

    clear_maintenance_status_for_endpoint(endpoint);
    clear_maintenance_status_for_endpoint(empty_endpoint);
}

#[test]
fn gateway_error_502_falls_back_to_maintenance_endpoint_with_per_origin_cooldown() {
    use crate::api::client::config::MaintenanceWindowState;
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    let srv = TestS3Server::with_hook(|req, _| {
        if req.method == "GET" && req.path == "/_s3nomi/maintenance" {
            return HookAction::Respond(
                MockHttpResponse::status(200).with_json(
                    serde_json::json!({
                        "maintenance": {
                            "state": "active",
                            "notice_id": "proxy-502-1",
                            "revision": 2,
                            "starts_at_zulu": "2026-08-02T01:00:00Z",
                            "ends_at_zulu": "2026-08-02T02:00:00Z",
                            "announced_at_zulu": "2026-08-01T23:00:00Z",
                            "cleared_at_zulu": null,
                            "reason_code": "scheduled_maintenance",
                            "backup_manifests_reminder": true,
                            "summary": "Gateway restarting",
                            "manifest_backup_guidance": "Export manifests offline."
                        }
                    })
                    .to_string(),
                ),
            );
        }
        if req.method == "GET" && req.path == "/" {
            return HookAction::Respond(
                MockHttpResponse::status(502)
                    .with_header("Content-Type", "text/html")
                    .with_body(b"<html>502 Bad Gateway</html>".to_vec()),
            );
        }
        HookAction::Delegate
    });

    clear_maintenance_status_for_endpoint(&srv.endpoint());
    let client = S3HttpClient::new(srv.endpoint(), "AK_502".into(), "SK_502".into());
    assert!(client.list_buckets().is_err());

    let cached = client
        .maintenance_window_status()
        .expect("502 fallback must populate active maintenance status");
    assert_eq!(cached.state, MaintenanceWindowState::Active);
    assert_eq!(cached.notice_id, "proxy-502-1");
    assert_eq!(cached.revision, 2);

    // Immediate second 502 must be throttled by the per-origin probe cooldown.
    assert!(client.list_buckets().is_err());
    let probe_count = srv
        .recorded_requests()
        .iter()
        .filter(|r| r.path == "/_s3nomi/maintenance")
        .count();
    assert_eq!(
        probe_count, 1,
        "cooldown must suppress redundant 502 fallback probes within the window"
    );

    clear_maintenance_status_for_endpoint(&srv.endpoint());
}

#[test]
fn metrics_request_rejects_redirect_maintenance_header_and_falls_back_on_unheadered_502() {
    use crate::api::client::config::MaintenanceWindowState;
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    let mode = std::sync::Arc::new(std::sync::Mutex::new("redirect_302"));
    let mode_h = mode.clone();
    let srv = TestS3Server::with_hook(move |req, _| {
        if req.method == "GET" && req.path == "/metrics" {
            return match *mode_h.lock().expect("mode lock") {
                "redirect_302" => HookAction::Respond(
                    MockHttpResponse::status(302)
                        .with_header("Location", "http://127.0.0.1:9/evil")
                        .with_header(
                            MAINTENANCE_HEADER,
                            "all_clear;id=metrics-1;rev=99;cleared=2026-08-01T02:00:00Z",
                        ),
                ),
                "outage_502" => HookAction::Respond(
                    MockHttpResponse::status(502)
                        .with_header("Content-Type", "text/html")
                        .with_body(b"<html>502 Bad Gateway</html>".to_vec()),
                ),
                _ => HookAction::Delegate,
            };
        }
        if req.method == "GET" && req.path == "/_s3nomi/maintenance" {
            return HookAction::Respond(
                MockHttpResponse::status(200).with_json(
                    serde_json::json!({
                        "maintenance": {
                            "state": "active",
                            "notice_id": "metrics-502",
                            "revision": 3,
                            "starts_at_zulu": "2026-08-03T01:00:00Z",
                            "ends_at_zulu": "2026-08-03T02:00:00Z",
                            "announced_at_zulu": "2026-08-02T22:00:00Z",
                            "cleared_at_zulu": null,
                            "reason_code": "scheduled_maintenance",
                            "backup_manifests_reminder": true,
                            "summary": "Scheduled metrics restart",
                            "manifest_backup_guidance": "Export manifests offline."
                        }
                    })
                    .to_string(),
                ),
            );
        }
        HookAction::Delegate
    });

    clear_maintenance_status_for_endpoint(&srv.endpoint());
    let client = S3HttpClient::new(srv.endpoint(), "AK_M".into(), "SK_M".into());

    let mut hdrs = http::HeaderMap::new();
    hdrs.insert(
        MAINTENANCE_HEADER,
        http::HeaderValue::from_static(
            "active;id=metrics-1;rev=1;start=2026-08-01T00:00:00Z;end=2026-08-01T01:00:00Z;backup_manifests=true",
        ),
    );
    assert!(record_maintenance_header_for_endpoint(
        &srv.endpoint(),
        &hdrs
    ));

    let (status, _) = client.fetch_metrics(None).expect("metrics 302 returned");
    assert_eq!(status, 302);
    let after_redir = client
        .maintenance_window_status()
        .expect("metrics redirect header must not clear active state");
    assert_eq!(after_redir.state, MaintenanceWindowState::Active);
    assert_eq!(after_redir.notice_id, "metrics-1");

    clear_maintenance_status_for_endpoint(&srv.endpoint());
    *mode.lock().expect("mode lock") = "outage_502";
    let (status_502, _) = client.fetch_metrics(None).expect("metrics 502 returned");
    assert_eq!(status_502, 502);
    let after_502 = client
        .maintenance_window_status()
        .expect("metrics 502 must trigger fallback probe");
    assert_eq!(after_502.state, MaintenanceWindowState::Active);
    assert_eq!(after_502.notice_id, "metrics-502");
    assert_eq!(after_502.revision, 3);

    clear_maintenance_status_for_endpoint(&srv.endpoint());
}

#[test]
fn maintenance_cache_evicts_all_clear_before_active_and_oldest_seq_at_capacity() {
    use crate::api::client::config::MaintenanceWindowState;

    let mut map = std::collections::HashMap::new();
    let active_for = |id: &str| {
        parse_maintenance_header_value(&format!(
            "active;id={id};rev=1;start=2026-08-01T00:00:00Z;end=2026-08-01T01:00:00Z;backup_manifests=true"
        ))
        .expect("valid active header")
    };
    let all_clear_for = |id: &str| {
        parse_maintenance_header_value(&format!(
            "all_clear;id={id};rev=2;cleared=2026-08-01T02:00:00Z"
        ))
        .expect("valid all_clear header")
    };

    // Fill 127 Active entries (seq 1..=127) and 1 newer AllClear entry (seq 500).
    for i in 1..MAX_MAINTENANCE_CACHE_ENTRIES {
        let origin = format!("https://active-{i}.example.test");
        assert!(store_maintenance_entry_in_map(
            &mut map,
            origin,
            active_for(&format!("a-{i}")),
            true,
            i as u64,
        ));
    }
    let cleared_origin = "https://cleared-newest.example.test".to_string();
    assert!(store_maintenance_entry_in_map(
        &mut map,
        cleared_origin.clone(),
        all_clear_for("c-newest"),
        true,
        500,
    ));
    assert_eq!(map.len(), MAX_MAINTENANCE_CACHE_ENTRIES);

    // Inserting entry 129 must evict the newer AllClear entry before the oldest Active entry.
    let overflow_1 = "https://overflow-1.example.test".to_string();
    assert!(store_maintenance_entry_in_map(
        &mut map,
        overflow_1.clone(),
        active_for("ov-1"),
        true,
        501,
    ));
    assert_eq!(map.len(), MAX_MAINTENANCE_CACHE_ENTRIES);
    assert!(
        !map.contains_key(&cleared_origin),
        "AllClear entry must be evicted before Active entries"
    );
    assert!(
        map.contains_key("https://active-1.example.test"),
        "oldest Active entry must be retained when an AllClear entry exists"
    );
    assert_eq!(
        map.get(&overflow_1).map(|e| e.status.state),
        Some(MaintenanceWindowState::Active)
    );

    // With all 128 entries Active, inserting another must evict the oldest seq (active-1).
    let overflow_2 = "https://overflow-2.example.test".to_string();
    assert!(store_maintenance_entry_in_map(
        &mut map,
        overflow_2.clone(),
        active_for("ov-2"),
        true,
        502,
    ));
    assert_eq!(map.len(), MAX_MAINTENANCE_CACHE_ENTRIES);
    assert!(
        !map.contains_key("https://active-1.example.test"),
        "oldest Active entry by seq must be evicted once all entries are Active"
    );
    assert!(map.contains_key("https://active-2.example.test"));
    assert!(map.contains_key(&overflow_2));
}

#[test]
fn notices_list_endpoint_ingests_embedded_maintenance_record_and_session_exposes_it() {
    use crate::api::client::config::{ConnectionConfig, MaintenanceWindowState};
    use crate::api::client::session::S3nomiSession;
    use crate::test_support::mock_s3::{HookAction, MockHttpResponse, TestS3Server};

    let srv = TestS3Server::with_hook(|req, _| {
        if req.method == "GET" && req.path == "/_s3nomi/notices" {
            return HookAction::Respond(
                MockHttpResponse::status(200).with_json(
                    serde_json::json!({
                        "pending_notices": 1,
                        "notices": [
                            {
                                "notice_id": "ntc-embed-1",
                                "created_at_ms": 1_700_000_000_000u64,
                                "kind": "account_status",
                                "acknowledged": false
                            }
                        ],
                        "maintenance": {
                            "state": "active",
                            "notice_id": "maint-embed-1",
                            "revision": 2,
                            "starts_at_zulu": "2026-09-01T03:00:00Z",
                            "ends_at_zulu": "2026-09-01T05:00:00Z",
                            "announced_at_zulu": "2026-08-31T18:00:00Z",
                            "cleared_at_zulu": null,
                            "reason_code": "gateway_release",
                            "backup_manifests_reminder": true,
                            "summary": "Gateway release maintenance window",
                            "manifest_backup_guidance": "Export bucket coordinate manifests offline."
                        }
                    })
                    .to_string(),
                ),
            );
        }
        if req.method == "GET" && req.path == "/_s3nomi/maintenance" {
            return HookAction::Respond(MockHttpResponse::status(404).with_text("not found"));
        }
        HookAction::Delegate
    });

    clear_maintenance_status_for_endpoint(&srv.endpoint());
    let client = S3HttpClient::new(srv.endpoint(), "AK_NTC".into(), "SK_NTC".into());
    let notices = client.list_account_notices().expect("list notices");
    assert_eq!(notices.len(), 1);

    let mut cfg = ConnectionConfig::default();
    cfg.endpoint = srv.endpoint();
    cfg.access_key = "AK_NTC".into();
    cfg.secret_key = "SK_NTC".into();
    let session = S3nomiSession::new(cfg);
    let current = session
        .current_maintenance_window()
        .expect("session current_maintenance_window");
    assert_eq!(current.state, MaintenanceWindowState::Active);
    assert_eq!(current.notice_id, "maint-embed-1");
    assert_eq!(current.reason_code, "gateway_release");

    let by_ep = S3nomiSession::maintenance_window_for_endpoint(srv.endpoint())
        .expect("static endpoint lookup");
    assert_eq!(by_ep.notice_id, "maint-embed-1");

    let probed = session
        .probe_maintenance_window(Some(srv.endpoint()))
        .expect("probe returns sticky active status even when /_s3nomi/maintenance is 404");
    assert_eq!(probed.state, MaintenanceWindowState::Active);

    clear_maintenance_status_for_endpoint(&srv.endpoint());
}
