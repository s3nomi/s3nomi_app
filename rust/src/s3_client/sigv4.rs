use super::S3HttpClient;
use crate::s3_utils::{hex_encode, sha256_hex};
use crate::utc_time::UtcDateTime;
use hmac::{Hmac, Mac};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::Sha256;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

static SIGV4_INVOCATION_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_mutating_invocation_id() -> String {
    let mut id_bytes = [0u8; 24];
    if getrandom::getrandom(&mut id_bytes[..16]).is_err() {
        let now_nanos = crate::utc_time::now_unix_millis().max(0) as u64;
        id_bytes[..8].copy_from_slice(&now_nanos.to_be_bytes());
    }
    let seq = SIGV4_INVOCATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    id_bytes[16..24].copy_from_slice(&seq.to_be_bytes());
    hex_encode(id_bytes)
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(data);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

impl S3HttpClient {
    pub(crate) fn derive_signing_key(&self, date_stamp: &str) -> Zeroizing<Vec<u8>> {
        let mut aws4_secret = Zeroizing::new(String::with_capacity(4 + self.secret_key.len()));
        aws4_secret.push_str("AWS4");
        aws4_secret.push_str(&self.secret_key);
        let k_date = hmac_sha256(aws4_secret.as_bytes(), date_stamp.as_bytes());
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
        date_time: Option<UtcDateTime>,
    ) -> HeaderMap {
        let payload_hash = sha256_hex(payload);
        self.sign_request_with_payload_hash(
            method,
            path,
            query,
            extra_headers,
            &payload_hash,
            date_time,
        )
    }

    pub(crate) fn sign_request_with_payload_hash(
        &self,
        method: &str,
        path: &str,
        query: &str,
        extra_headers: &[(&str, &str)],
        payload_hash: &str,
        date_time: Option<UtcDateTime>,
    ) -> HeaderMap {
        let now = date_time.unwrap_or_else(UtcDateTime::now);
        let date_iso = now.format_sigv4_iso();
        let date_stamp = now.format_sigv4_date();

        let ep_bytes = self.endpoint.as_bytes();
        let is_https = ep_bytes
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"));
        let is_http = !is_https
            && ep_bytes
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"));
        let without_scheme = if is_https {
            &self.endpoint[8..]
        } else if is_http {
            &self.endpoint[7..]
        } else {
            self.endpoint.as_str()
        };
        let raw_host = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
        // Strip default port (:80 for http, :443 for https) and lowercase to match HTTP client Host header normalization.
        let host = if is_http {
            raw_host.strip_suffix(":80").unwrap_or(raw_host)
        } else if is_https {
            raw_host.strip_suffix(":443").unwrap_or(raw_host)
        } else {
            raw_host
        }
        .to_ascii_lowercase();

        let mut headers_map: BTreeMap<String, String> = BTreeMap::new();
        headers_map.insert("host".to_string(), host);
        headers_map.insert("x-amz-date".to_string(), date_iso.clone());
        headers_map.insert("x-amz-content-sha256".to_string(), payload_hash.to_string());

        for (k, v) in extra_headers {
            headers_map.insert(k.to_lowercase(), v.trim().to_string());
        }

        let method_upper = method.trim().to_ascii_uppercase();
        if date_time.is_none()
            && matches!(method_upper.as_str(), "PUT" | "POST" | "DELETE" | "PATCH")
            && !headers_map.contains_key("amz-sdk-invocation-id")
        {
            headers_map.insert(
                "amz-sdk-invocation-id".to_string(),
                next_mutating_invocation_id(),
            );
        }

        let signed_headers = headers_map.keys().cloned().collect::<Vec<_>>().join(";");

        let canonical_headers = headers_map
            .iter()
            .map(|(k, v)| format!("{}:{}\n", k, v))
            .collect::<String>();

        let canonical_uri: Cow<'_, str> = if path.is_empty() {
            Cow::Borrowed("/")
        } else if path.starts_with('/') {
            Cow::Borrowed(path)
        } else {
            Cow::Owned(format!("/{}", path))
        };

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method_upper, canonical_uri, query, canonical_headers, signed_headers, payload_hash
        );

        let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
        let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            date_iso, credential_scope, canonical_request_hash
        );

        let signing_key = self.derive_signing_key(&date_stamp);
        let sig_bytes = hmac_sha256(&signing_key, string_to_sign.as_bytes());
        let signature = hex_encode(&*sig_bytes);

        let auth_value = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key, credential_scope, signed_headers, signature
        );

        let mut req_headers = HeaderMap::new();
        for (k, v) in &headers_map {
            if k == "host" {
                continue;
            }
            if let (Ok(h_name), Ok(h_val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                req_headers.insert(h_name, h_val);
            }
        }
        if let Ok(auth_header) = HeaderValue::from_str(&auth_value) {
            req_headers.insert(http::header::AUTHORIZATION, auth_header);
        }

        req_headers
    }

    /// Builds SigV4-authenticated headers for `GET` byte-range requests.
    ///
    /// Both `wasm32` and native targets unconditionally include `range` and optional `if-match`
    /// inside SigV4 `SignedHeaders` (`37.1`) so intermediaries cannot tamper with byte ranges
    /// or strip ETag preconditions; browser XHR pairs this with unsigned
    /// `cache-control: no-cache, no-store, max-age=0` (and never `pragma: no-cache` or
    /// un-signed query params).
    pub(crate) fn build_range_request_headers(
        &self,
        path: &str,
        range_val: &str,
        quoted_if_match: Option<&str>,
    ) -> HeaderMap {
        let mut extra: Vec<(&str, &str)> = vec![("range", range_val)];
        if let Some(im) = quoted_if_match {
            extra.push(("if-match", im));
        }
        self.sign_request("GET", path, "", &extra, &[], None)
    }
}
