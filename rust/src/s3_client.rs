use std::collections::BTreeMap;
use std::time::Duration;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::blocking::Client as ReqwestClient;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, Default)]
pub struct S3ObjectRecord {
    pub key: String,
    pub size_bytes: u64,
    pub last_modified: i64,
    pub etag: String,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PutObjectResult {
    pub key: String,
    pub etag: String,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
}

#[derive(Debug, Clone)]
pub struct S3HttpClient {
    pub endpoint: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    client: ReqwestClient,
}

impl S3HttpClient {
    pub fn new(endpoint: String, access_key: String, secret_key: String) -> Self {
        let clean_endpoint = endpoint.trim_end_matches('/').to_string();
        let client = ReqwestClient::builder()
            .timeout(Duration::from_secs(35))
            .build()
            .unwrap_or_else(|_| ReqwestClient::new());

        Self {
            endpoint: clean_endpoint,
            access_key,
            secret_key,
            region: "us-east-1".to_string(),
            client,
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.endpoint.trim().is_empty()
            && !self.access_key.trim().is_empty()
            && !self.secret_key.trim().is_empty()
    }

    fn derive_signing_key(&self, date_stamp: &str) -> Vec<u8> {
        let k_date = hmac_sha256(format!("AWS4{}", self.secret_key).as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        hmac_sha256(&k_service, b"aws4_request")
    }

    pub fn sign_request(
        &self,
        method: &str,
        path: &str,
        query: &str,
        extra_headers: &[(&str, &str)],
        payload: &[u8],
        date_time: Option<DateTime<Utc>>,
    ) -> HeaderMap {
        let now = date_time.unwrap_or_else(Utc::now);
        let date_iso = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let host = if let Some(stripped) = self.endpoint.strip_prefix("http://") {
            stripped.to_string()
        } else if let Some(stripped) = self.endpoint.strip_prefix("https://") {
            stripped.to_string()
        } else {
            self.endpoint.clone()
        };

        let payload_hash = sha256_hex(payload);

        let mut headers_map: BTreeMap<String, String> = BTreeMap::new();
        headers_map.insert("host".to_string(), host);
        headers_map.insert("x-amz-date".to_string(), date_iso.clone());
        headers_map.insert("x-amz-content-sha256".to_string(), payload_hash.clone());

        for (k, v) in extra_headers {
            headers_map.insert(k.to_lowercase(), v.trim().to_string());
        }

        let signed_headers = headers_map
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(";");

        let canonical_headers = headers_map
            .iter()
            .map(|(k, v)| format!("{}:{}\n", k, v))
            .collect::<String>();

        let canonical_uri = if path.is_empty() {
            "/".to_string()
        } else if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}", path)
        };

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.to_uppercase(),
            canonical_uri,
            query,
            canonical_headers,
            signed_headers,
            payload_hash
        );

        let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
        let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            date_iso, credential_scope, canonical_request_hash
        );

        let signing_key = self.derive_signing_key(&date_stamp);
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        let auth_value = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key, credential_scope, signed_headers, signature
        );

        let mut req_headers = HeaderMap::new();
        for (k, v) in &headers_map {
            if k == "host" {
                continue;
            }
            if let (Ok(h_name), Ok(h_val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
                req_headers.insert(h_name, h_val);
            }
        }
        if let Ok(auth_header) = HeaderValue::from_str(&auth_value) {
            req_headers.insert(reqwest::header::AUTHORIZATION, auth_header);
        }

        req_headers
    }

    pub fn put_object(
        &self,
        bucket: &str,
        key: &str,
        payload: Vec<u8>,
        is_sync: bool,
    ) -> Result<PutObjectResult, String> {
        let clean_key = key.trim().trim_start_matches('/');
        let path = format!("/{}/{}", bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        let mut extra_headers = vec![
            ("content-type", "application/octet-stream"),
        ];
        if is_sync {
            extra_headers.push(("x-s3nomi-sync", "true"));
        }
        if clean_key.ends_with('/') || payload.is_empty() {
            extra_headers.push(("x-amz-meta-x-amz-key", "folder-marker"));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "folder-marker"));
        } else {
            extra_headers.push(("x-amz-meta-x-amz-key", "chacha20-poly1305"));
            extra_headers.push(("x-amz-meta-x-amz-key-v2", "chacha20-poly1305"));
        }

        let headers = self.sign_request("PUT", &path, "", &extra_headers, &payload, None);

        let resp = self
            .client
            .put(&url)
            .headers(headers)
            .body(payload.clone())
            .send()
            .map_err(|e| {
                let mut msg = format!("S3 PUT failed: {}", e);
                let mut curr: &dyn std::error::Error = &e;
                while let Some(src) = curr.source() {
                    msg.push_str(&format!(" (caused by: {})", src));
                    curr = src;
                }
                msg
            })?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().unwrap_or_default();
            return Err(format!("S3 PUT returned status {}: {}", status, err_text));
        }

        let resp_headers = resp.headers();

        let etag = resp_headers
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim_matches('"')
            .to_string();

        let data_map = resp_headers
            .get("x-amz-meta-datamap")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                if clean_key.ends_with('/') {
                    format!("autonomi://folder-marker/{}", &sha256_hex(clean_key.as_bytes())[..16])
                } else {
                    format!("autonomi://datamap/{}/{}", bucket, &sha256_hex(&payload)[..16])
                }
            });

        let batch_offset = resp_headers
            .get("x-amz-meta-batch-offset")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let file_length = resp_headers
            .get("x-amz-meta-file-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(payload.len() as u64);

        Ok(PutObjectResult {
            key: clean_key.to_string(),
            etag,
            data_map,
            batch_offset,
            file_length,
        })
    }

    pub fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, String> {
        let clean_key = key.trim().trim_start_matches('/');
        let path = format!("/{}/{}", bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        let headers = self.sign_request("GET", &path, "", &[], &[], None);

        let resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .map_err(|e| format!("S3 GET failed: {}", e))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().unwrap_or_default();
            return Err(format!("S3 GET returned status {}: {}", status, err_text));
        }

        resp.bytes()
            .map(|b| b.to_vec())
            .map_err(|e| format!("Failed to read response body: {}", e))
    }

    pub fn delete_object(&self, bucket: &str, key: &str) -> Result<(), String> {
        let clean_key = key.trim().trim_start_matches('/');
        let path = format!("/{}/{}", bucket, clean_key);
        let url = format!("{}{}", self.endpoint, path);

        let headers = self.sign_request("DELETE", &path, "", &[], &[], None);

        let resp = self
            .client
            .delete(&url)
            .headers(headers)
            .send()
            .map_err(|e| format!("S3 DELETE failed: {}", e))?;

        let status = resp.status();
        if !status.is_success() && status.as_u16() != 404 && status.as_u16() != 204 {
            let err_text = resp.text().unwrap_or_default();
            return Err(format!("S3 DELETE returned status {}: {}", status, err_text));
        }

        Ok(())
    }

    pub fn list_objects(&self, bucket: &str, prefix: &str) -> Result<Vec<S3ObjectRecord>, String> {
        let path = format!("/{}", bucket);
        let query = if prefix.is_empty() {
            "list-type=2".to_string()
        } else {
            format!("list-type=2&prefix={}", prefix)
        };
        let url = format!("{}{}?{}", self.endpoint, path, query);

        let headers = self.sign_request("GET", &path, &query, &[], &[], None);

        let resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .map_err(|e| format!("S3 ListObjectsV2 failed: {}", e))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().unwrap_or_default();
            return Err(format!("S3 ListObjectsV2 returned status {}: {}", status, err_text));
        }

        let xml = resp.text().map_err(|e| format!("Failed to parse response: {}", e))?;
        parse_list_objects_xml(&xml, bucket)
    }

    pub fn list_buckets(&self) -> Result<Vec<String>, String> {
        let path = "/";
        let url = format!("{}{}", self.endpoint, path);

        let headers = self.sign_request("GET", path, "", &[], &[], None);

        let resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .map_err(|e| format!("S3 ListBuckets failed: {}", e))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().unwrap_or_default();
            return Err(format!("S3 ListBuckets returned status {}: {}", status, err_text));
        }

        let xml = resp.text().map_err(|e| format!("Failed to parse response: {}", e))?;
        parse_list_buckets_xml(&xml)
    }

    pub fn create_bucket(&self, bucket: &str) -> Result<(), String> {
        let path = format!("/{}", bucket);
        let url = format!("{}{}", self.endpoint, path);

        let headers = self.sign_request("PUT", &path, "", &[], &[], None);

        let resp = self
            .client
            .put(&url)
            .headers(headers)
            .send()
            .map_err(|e| format!("S3 CreateBucket failed: {}", e))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().unwrap_or_default();
            return Err(format!("S3 CreateBucket returned status {}: {}", status, err_text));
        }

        Ok(())
    }

    pub fn delete_bucket(&self, bucket: &str) -> Result<(), String> {
        let path = format!("/{}", bucket);
        let url = format!("{}{}", self.endpoint, path);

        let headers = self.sign_request("DELETE", &path, "", &[], &[], None);

        let resp = self
            .client
            .delete(&url)
            .headers(headers)
            .send()
            .map_err(|e| format!("S3 DeleteBucket failed: {}", e))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().unwrap_or_default();
            return Err(format!("S3 DeleteBucket returned status {}: {}", status, err_text));
        }

        Ok(())
    }
}

pub fn parse_list_objects_xml(xml: &str, bucket: &str) -> Result<Vec<S3ObjectRecord>, String> {
    let mut records = Vec::new();
    let mut pos = 0;

    while let Some(start_idx) = xml[pos..].find("<Contents>") {
        let abs_start = pos + start_idx;
        let end_idx = match xml[abs_start..].find("</Contents>") {
            Some(e) => abs_start + e + 11,
            None => break,
        };
        let chunk = &xml[abs_start..end_idx];
        pos = end_idx;

        let key = extract_tag_value(chunk, "Key").unwrap_or_default();
        let size_str = extract_tag_value(chunk, "Size").unwrap_or_default();
        let size_bytes = size_str.parse::<u64>().unwrap_or(0);
        let etag = extract_tag_value(chunk, "ETag")
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();

        let clean_key_hash = &sha256_hex(key.as_bytes())[..12];
        let data_map = if key.ends_with('/') {
            format!("autonomi://folder-marker/{}", clean_key_hash)
        } else {
            format!("autonomi://datamap/{}/{}", bucket, clean_key_hash)
        };

        if !key.is_empty() {
            records.push(S3ObjectRecord {
                key: key.to_string(),
                size_bytes,
                last_modified: Utc::now().timestamp_millis(),
                etag,
                data_map,
                batch_offset: 0,
                file_length: size_bytes,
            });
        }
    }

    Ok(records)
}

pub fn parse_list_buckets_xml(xml: &str) -> Result<Vec<String>, String> {
    let mut buckets = Vec::new();
    let mut pos = 0;

    while let Some(start_idx) = xml[pos..].find("<Bucket>") {
        let abs_start = pos + start_idx;
        let end_idx = match xml[abs_start..].find("</Bucket>") {
            Some(e) => abs_start + e + 9,
            None => break,
        };
        let chunk = &xml[abs_start..end_idx];
        pos = end_idx;

        if let Some(name) = extract_tag_value(chunk, "Name") {
            if !name.trim().is_empty() {
                buckets.push(name.trim().to_string());
            }
        }
    }

    Ok(buckets)
}

fn extract_tag_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_tag = format!("<{}>", tag);
    let close_tag = format!("</{}>", tag);
    let start = xml.find(&open_tag)? + open_tag.len();
    let end = xml[start..].find(&close_tag)? + start;
    Some(&xml[start..end])
}

#[cfg(test)]
mod tests {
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
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/20261011/us-east-1/s3/aws4_request"));
        assert!(auth.contains("SignedHeaders="));
        assert!(auth.contains("Signature="));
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
        assert_eq!(records[1].key, "photos/");
        assert_eq!(records[1].size_bytes, 0);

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

        // Malformed and edge case XML
        let malformed_obj_xml = "<Contents><Key>unclosed_content";
        let empty_obj_records = parse_list_objects_xml(malformed_obj_xml, "b").unwrap();
        assert_eq!(empty_obj_records.len(), 0);

        let empty_key_xml = "<Contents><Key></Key><Size>0</Size></Contents>";
        assert_eq!(parse_list_objects_xml(empty_key_xml, "b").unwrap().len(), 0);

        let malformed_b_xml = "<Bucket><Name>unclosed_bucket";
        assert_eq!(parse_list_buckets_xml(malformed_b_xml).unwrap().len(), 0);

        let empty_b_name_xml = "<Bucket><Name>   </Name></Bucket>";
        assert_eq!(parse_list_buckets_xml(empty_b_name_xml).unwrap().len(), 0);
    }

    fn spawn_mock_s3_server(responses: Vec<(u16, Vec<(&'static str, &'static str)>, Vec<u8>)>) -> (String, std::sync::mpsc::Sender<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();

        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for (status, headers, body) in responses {
                if rx.try_recv().is_ok() {
                    break;
                }
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 2048];
                    let _ = stream.read(&mut req_buf);
                    let status_text = match status {
                        200 => "200 OK",
                        204 => "204 No Content",
                        403 => "403 Forbidden",
                        404 => "404 Not Found",
                        409 => "409 Conflict",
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
        let c2 = S3HttpClient::new("http://127.0.0.1".to_string(), "".to_string(), "sk".to_string());
        assert!(!c2.is_configured());
        let c3 = S3HttpClient::new("http://127.0.0.1".to_string(), "ak".to_string(), "".to_string());
        assert!(!c3.is_configured());
        let c4 = S3HttpClient::new("http://127.0.0.1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(c4.is_configured());

        // HTTPS scheme and no-scheme endpoint host stripping
        let c_https = S3HttpClient::new("https://s3.eu-west-1.amazonaws.com".to_string(), "ak".to_string(), "sk".to_string());
        let h_https = c_https.sign_request("GET", "/test", "", &[], &[], None);
        assert!(h_https.contains_key("authorization"));

        let c_noscheme = S3HttpClient::new("127.0.0.1:9000".to_string(), "ak".to_string(), "sk".to_string());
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
            (200, vec![
                ("etag", "\"etag123\""),
                ("x-amz-meta-datamap", "autonomi://confirmed-map"),
                ("x-amz-meta-batch-offset", "1024"),
                ("x-amz-meta-file-length", "2048"),
            ], vec![]),
            (200, vec![
                ("etag", "\"folderetag\""),
            ], vec![]),
            (403, vec![], b"Access Denied: Unencrypted".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        // Standard put with explicit meta headers
        let res1 = client.put_object("b1", "file.pdf", b"data".to_vec(), false).unwrap();
        assert_eq!(res1.etag, "etag123");
        assert_eq!(res1.data_map, "autonomi://confirmed-map");
        assert_eq!(res1.batch_offset, 1024);
        assert_eq!(res1.file_length, 2048);

        // Folder marker put without datamap header
        let res2 = client.put_object("b1", "docs/", vec![], true).unwrap();
        assert_eq!(res2.etag, "folderetag");
        assert!(res2.data_map.starts_with("autonomi://folder-marker/"));

        // Error status response
        let res3 = client.put_object("b1", "bad.pdf", b"plain".to_vec(), false);
        assert!(res3.is_err());
        assert!(res3.unwrap_err().contains("status 403 Forbidden"));

        // Connection failure
        let bad_client = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad_client.put_object("b1", "f", vec![], false).is_err());
    }

    #[test]
    fn test_s3_client_get_object_variations() {
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![("content-type", "application/octet-stream")], b"downloaded_bytes_123".to_vec()),
            (404, vec![], b"NoSuchKey".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        let bytes = client.get_object("b1", "file.pdf").unwrap();
        assert_eq!(bytes, b"downloaded_bytes_123");

        let err = client.get_object("b1", "non_existent.pdf");
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("status 404 Not Found"));

        let bad_client = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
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

        let bad_client = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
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

        let bad_client = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad_client.list_objects("b1", "").is_err());
    }

    #[test]
    fn test_s3_client_bucket_management_variations() {
        let list_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>b_test</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
        let (ep, _tx) = spawn_mock_s3_server(vec![
            (200, vec![], list_xml.as_bytes().to_vec()),
            (500, vec![], b"Bucket Error".to_vec()),
            (200, vec![], vec![]),
            (409, vec![], b"BucketAlreadyExists".to_vec()),
            (204, vec![], vec![]),
            (404, vec![], b"NoSuchBucket".to_vec()),
        ]);

        let client = S3HttpClient::new(ep, "ak".to_string(), "sk".to_string());

        // list_buckets
        let b = client.list_buckets().unwrap();
        assert_eq!(b, vec!["b_test"]);
        assert!(client.list_buckets().is_err());

        // create_bucket
        assert!(client.create_bucket("new-b").is_ok());
        let create_err = client.create_bucket("new-b");
        assert!(create_err.is_err());
        assert!(create_err.unwrap_err().contains("status 409"));

        // delete_bucket
        assert!(client.delete_bucket("del-b").is_ok());
        let del_err = client.delete_bucket("del-b");
        assert!(del_err.is_err());
        assert!(del_err.unwrap_err().contains("status 404"));

        // network failures
        let bad = S3HttpClient::new("http://127.0.0.1:1".to_string(), "ak".to_string(), "sk".to_string());
        assert!(bad.list_buckets().is_err());
        assert!(bad.create_bucket("b").is_err());
        assert!(bad.delete_bucket("b").is_err());
    }
}


