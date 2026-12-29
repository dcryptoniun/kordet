//! Direct Cloudflare R2 / S3-compatible multipart client with AWS SigV4 and rolling presigned URLs.

use crate::error::{KordetError, Result};
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, SignableBody, SignableRequest, SignatureLocation, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use bytes::Bytes;
use reqwest::Client;
use reqwest::header::{
    CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue, RANGE,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};
use url::Url;

/// Default batch size for rolling presigned URLs (Kordet spec §4.1).
pub const DEFAULT_PRESIGN_BATCH_SIZE: usize = 16;

/// Default TTL for rolling presigned URLs (30 minutes).
pub const DEFAULT_PRESIGN_TTL_SECS: u64 = 30 * 60;

/// Storage provider configuration for direct S3/R2 API access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Direct S3-compatible endpoint (e.g. `https://<account>.r2.cloudflarestorage.com`).
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    /// Path-style (`https://endpoint/bucket/key`) is safest for R2, MinIO, and local tests.
    #[serde(default = "default_true")]
    pub force_path_style: bool,
    /// Optional custom public download portal base URL.
    #[serde(default)]
    pub portal_base_url: Option<String>,
}

fn default_true() -> bool {
    true
}

impl StorageConfig {
    /// Validates endpoint safety: rejects throttled `*.r2.dev` public domains and enforces HTTPS
    /// for non-loopback hosts.
    pub fn validate(&self) -> Result<Url> {
        if self.bucket.trim().is_empty() {
            return Err(KordetError::Config("bucket name cannot be empty".into()));
        }
        let parsed = Url::parse(self.endpoint.trim())?;
        let host = parsed
            .host_str()
            .ok_or_else(|| KordetError::DisallowedEndpoint("endpoint missing host".into()))?
            .to_ascii_lowercase();

        if host.ends_with(".r2.dev") || host == "r2.dev" {
            return Err(KordetError::DisallowedEndpoint(
                "r2.dev public domains are throttled and unsupported; use https://<account>.r2.cloudflarestorage.com or a custom domain".into(),
            ));
        }

        let is_loopback = host == "localhost" || host == "127.0.0.1" || host == "::1";
        if parsed.scheme() != "https" && !is_loopback {
            return Err(KordetError::DisallowedEndpoint(format!(
                "endpoint '{host}' must use https://"
            )));
        }
        Ok(parsed)
    }

    /// Formats the canonical object URL for `key`.
    pub fn object_url(&self, key: &str) -> Result<Url> {
        let base = self.validate()?;
        let clean_key = key.trim_start_matches('/');
        if self.force_path_style {
            let mut url = base.clone();
            let base_path = base.path().trim_end_matches('/');
            url.set_path(&format!("{base_path}/{}/{clean_key}", self.bucket));
            Ok(url)
        } else {
            let host = base
                .host_str()
                .ok_or_else(|| KordetError::Config("missing endpoint host".into()))?;
            let scheme = base.scheme();
            let port = base.port().map(|p| format!(":{p}")).unwrap_or_default();
            Ok(Url::parse(&format!(
                "{scheme}://{}.{host}{port}/{clean_key}",
                self.bucket
            ))?)
        }
    }
}

/// Rolling presigned URL descriptor for one multipart upload part.
#[derive(Debug, Clone)]
pub struct PresignedPartUrl {
    pub part_number: u32,
    pub url: String,
    pub expires_at: SystemTime,
}

/// Direct S3 / Cloudflare R2 client supporting multipart uploads, rolling presigned URL batches,
/// ranged downloads, and immediate object purging.
#[derive(Clone)]
pub struct S3Client {
    http: Client,
    config: StorageConfig,
}

impl S3Client {
    /// Creates a validated S3/R2 client backed by rustls HTTP/2.
    pub fn new(config: StorageConfig) -> Result<Self> {
        let _ = config.validate()?;
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(600))
            .pool_max_idle_per_host(32)
            .build()?;
        Ok(Self { http, config })
    }

    /// Returns a reference to the active storage configuration.
    pub fn config(&self) -> &StorageConfig {
        &self.config
    }

    /// Signs an HTTP request using AWS Signature Version 4 (Authorization header).
    fn sign_request(
        &self,
        method: &str,
        url: &Url,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HeaderMap> {
        let creds = Credentials::new(
            &self.config.access_key_id,
            &self.config.secret_access_key,
            None,
            None,
            "kordet",
        );
        let identity = creds.into();
        let mut settings = SigningSettings::default();
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;

        let region = if self.config.region.trim().is_empty() {
            "auto"
        } else {
            self.config.region.trim()
        };

        let signing_params = v4::SigningParams::builder()
            .identity(&identity)
            .region(region)
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|e| KordetError::Signing(e.to_string()))?;

        let signable_request = SignableRequest::new(
            method,
            url.as_str(),
            extra_headers.iter().copied(),
            SignableBody::Bytes(body),
        )
        .map_err(|e| KordetError::Signing(e.to_string()))?;

        let (instructions, _sig) = sign(signable_request, &signing_params.into())
            .map_err(|e| KordetError::Signing(e.to_string()))?
            .into_parts();

        let mut headers = HeaderMap::new();
        for (name, val) in extra_headers {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes())
                    .map_err(|e| KordetError::Signing(e.to_string()))?,
                HeaderValue::from_str(val).map_err(|e| KordetError::Signing(e.to_string()))?,
            );
        }
        for (name, val) in instructions.headers() {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes())
                    .map_err(|e| KordetError::Signing(e.to_string()))?,
                HeaderValue::from_str(val).map_err(|e| KordetError::Signing(e.to_string()))?,
            );
        }
        Ok(headers)
    }

    /// Generates a rolling batch of presigned `PUT` URLs for multipart upload parts.
    pub fn presign_upload_part_batch(
        &self,
        key: &str,
        upload_id: &str,
        part_numbers: &[u32],
        ttl: Duration,
    ) -> Result<Vec<PresignedPartUrl>> {
        let creds = Credentials::new(
            &self.config.access_key_id,
            &self.config.secret_access_key,
            None,
            None,
            "kordet",
        );
        let identity = creds.into();
        let region = if self.config.region.trim().is_empty() {
            "auto"
        } else {
            self.config.region.trim()
        };
        let now = SystemTime::now();
        let expires_at = now + ttl;
        let mut results = Vec::with_capacity(part_numbers.len());

        for &part_number in part_numbers {
            let mut url = self.config.object_url(key)?;
            url.query_pairs_mut()
                .append_pair("partNumber", &part_number.to_string())
                .append_pair("uploadId", upload_id);

            let mut settings = SigningSettings::default();
            settings.signature_location = SignatureLocation::QueryParams;
            settings.expires_in = Some(ttl);

            let signing_params = v4::SigningParams::builder()
                .identity(&identity)
                .region(region)
                .name("s3")
                .time(now)
                .settings(settings)
                .build()
                .map_err(|e| KordetError::Signing(e.to_string()))?;

            let req = SignableRequest::new(
                "PUT",
                url.as_str(),
                std::iter::empty(),
                SignableBody::UnsignedPayload,
            )
            .map_err(|e| KordetError::Signing(e.to_string()))?;

            let (instructions, _sig) = sign(req, &signing_params.into())
                .map_err(|e| KordetError::Signing(e.to_string()))?
                .into_parts();

            let mut signed_url = url.clone();
            {
                let mut pairs = signed_url.query_pairs_mut();
                for (k, v) in instructions.params() {
                    pairs.append_pair(k, v);
                }
            }

            results.push(PresignedPartUrl {
                part_number,
                url: signed_url.to_string(),
                expires_at,
            });
        }

        Ok(results)
    }

    /// Maximum SigV4 presigned URL lifetime allowed by S3 and Cloudflare R2 (7 days).
    pub const MAX_PRESIGN_GET_TTL_SECS: u64 = 7 * 86_400;

    /// Generates a presigned `GET` URL so external recipients can download directly without
    /// needing any bucket credentials. TTL is clamped to S3/R2's 7-day SigV4 limit.
    pub fn presign_get_object(&self, key: &str, ttl: Duration) -> Result<String> {
        let clamped_ttl = ttl.min(Duration::from_secs(Self::MAX_PRESIGN_GET_TTL_SECS));
        let creds = Credentials::new(
            &self.config.access_key_id,
            &self.config.secret_access_key,
            None,
            None,
            "kordet",
        );
        let identity = creds.into();
        let region = if self.config.region.trim().is_empty() {
            "auto"
        } else {
            self.config.region.trim()
        };
        let url = self.config.object_url(key)?;

        let mut settings = SigningSettings::default();
        settings.signature_location = SignatureLocation::QueryParams;
        settings.expires_in = Some(clamped_ttl);

        let signing_params = v4::SigningParams::builder()
            .identity(&identity)
            .region(region)
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|e| KordetError::Signing(e.to_string()))?;

        let req = SignableRequest::new(
            "GET",
            url.as_str(),
            std::iter::empty(),
            SignableBody::UnsignedPayload,
        )
        .map_err(|e| KordetError::Signing(e.to_string()))?;

        let (instructions, _sig) = sign(req, &signing_params.into())
            .map_err(|e| KordetError::Signing(e.to_string()))?
            .into_parts();

        let mut signed_url = url;
        {
            let mut pairs = signed_url.query_pairs_mut();
            for (k, v) in instructions.params() {
                pairs.append_pair(k, v);
            }
        }
        Ok(signed_url.to_string())
    }

    /// Initiates a multipart upload enforcing `STANDARD` storage class.
    pub async fn create_multipart_upload(&self, key: &str, content_type: &str) -> Result<String> {
        let mut url = self.config.object_url(key)?;
        url.set_query(Some("uploads"));
        let headers = self.sign_request(
            "POST",
            &url,
            &[
                ("content-type", content_type),
                ("x-amz-storage-class", "STANDARD"),
            ],
            b"",
        )?;
        let resp = self.http.post(url).headers(headers).send().await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if !(200..300).contains(&status) {
            return Err(KordetError::StorageApi {
                status,
                message: text,
            });
        }
        extract_xml_tag(&text, "UploadId").ok_or_else(|| KordetError::StorageApi {
            status,
            message: format!("missing UploadId in CreateMultipartUpload response: {text}"),
        })
    }

    /// Uploads a single part using a rolling presigned `PUT` URL and returns its `ETag`.
    pub async fn upload_part_presigned(&self, presigned_url: &str, data: Bytes) -> Result<String> {
        let len = data.len();
        let resp = self
            .http
            .put(presigned_url)
            .header(CONTENT_LENGTH, len)
            .body(data)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let msg = resp.text().await.unwrap_or_default();
            return Err(KordetError::StorageApi {
                status,
                message: msg,
            });
        }
        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "\"unknown\"".into());
        Ok(etag)
    }

    /// Finalizes a multipart upload with ordered `(part_number, etag)` entries.
    pub async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<()> {
        let mut url = self.config.object_url(key)?;
        url.query_pairs_mut().append_pair("uploadId", upload_id);

        let mut sorted = parts.to_vec();
        sorted.sort_by_key(|(num, _)| *num);

        let mut xml = String::from("<CompleteMultipartUpload>");
        for (num, etag) in sorted {
            let clean_etag = etag.trim_matches('"');
            xml.push_str(&format!(
                "<Part><PartNumber>{num}</PartNumber><ETag>\"{clean_etag}\"</ETag></Part>"
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");

        let body = xml.into_bytes();
        let headers =
            self.sign_request("POST", &url, &[("content-type", "application/xml")], &body)?;
        let resp = self
            .http
            .post(url)
            .headers(headers)
            .body(body)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let msg = resp.text().await.unwrap_or_default();
            return Err(KordetError::StorageApi {
                status,
                message: msg,
            });
        }
        Ok(())
    }

    /// Aborts an incomplete multipart upload so no orphan storage charges accrue.
    pub async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<()> {
        let mut url = self.config.object_url(key)?;
        url.query_pairs_mut().append_pair("uploadId", upload_id);
        let headers = self.sign_request("DELETE", &url, &[], b"")?;
        let resp = self.http.delete(url).headers(headers).send().await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) && status != 404 {
            let msg = resp.text().await.unwrap_or_default();
            return Err(KordetError::StorageApi {
                status,
                message: msg,
            });
        }
        Ok(())
    }

    /// Uploads a small object (e.g. `manifest.json`) enforcing `STANDARD` storage class.
    pub async fn put_object(&self, key: &str, content_type: &str, data: Vec<u8>) -> Result<()> {
        let url = self.config.object_url(key)?;
        let mut headers = self.sign_request(
            "PUT",
            &url,
            &[
                ("content-type", content_type),
                ("x-amz-storage-class", "STANDARD"),
            ],
            &data,
        )?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
        let resp = self
            .http
            .put(url)
            .headers(headers)
            .body(data)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let msg = resp.text().await.unwrap_or_default();
            return Err(KordetError::StorageApi {
                status,
                message: msg,
            });
        }
        Ok(())
    }

    /// Downloads an entire object (authenticated via SigV4).
    pub async fn get_object(&self, key: &str) -> Result<Bytes> {
        let url = self.config.object_url(key)?;
        let headers = self.sign_request("GET", &url, &[], b"")?;
        let resp = self.http.get(url).headers(headers).send().await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let msg = resp.text().await.unwrap_or_default();
            return Err(KordetError::StorageApi {
                status,
                message: msg,
            });
        }
        Ok(resp.bytes().await?)
    }

    /// Downloads an inclusive byte range (`Range: bytes=start-end`) of an object.
    pub async fn get_object_range(
        &self,
        key: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Bytes> {
        let url = self.config.object_url(key)?;
        let range_val = format!("bytes={start}-{end_inclusive}");
        let mut headers = self.sign_request("GET", &url, &[("range", &range_val)], b"")?;
        headers.insert(
            RANGE,
            HeaderValue::from_str(&range_val).map_err(|e| KordetError::Config(e.to_string()))?,
        );
        let resp = self.http.get(url).headers(headers).send().await?;
        let status = resp.status().as_u16();
        if status != 200 && status != 206 {
            let msg = resp.text().await.unwrap_or_default();
            return Err(KordetError::StorageApi {
                status,
                message: msg,
            });
        }
        Ok(resp.bytes().await?)
    }

    /// Deletes a single object (treats HTTP 404 as success for idempotent purges).
    pub async fn delete_object(&self, key: &str) -> Result<()> {
        let url = self.config.object_url(key)?;
        let headers = self.sign_request("DELETE", &url, &[], b"")?;
        let resp = self.http.delete(url).headers(headers).send().await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) && status != 404 {
            let msg = resp.text().await.unwrap_or_default();
            return Err(KordetError::StorageApi {
                status,
                message: msg,
            });
        }
        Ok(())
    }

    /// Sends a lightweight `HEAD` probe to verify bucket credentials & connectivity.
    pub async fn head_bucket(&self) -> Result<()> {
        let mut url = self.config.validate()?;
        if self.config.force_path_style {
            let base_path = url.path().trim_end_matches('/').to_string();
            url.set_path(&format!("{base_path}/{}", self.config.bucket));
        }
        let headers = self.sign_request("HEAD", &url, &[], b"")?;
        let resp = self.http.head(url).headers(headers).send().await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(KordetError::StorageApi {
                status,
                message: format!(
                    "bucket '{}' unreachable or unauthorized",
                    self.config.bucket
                ),
            });
        }
        Ok(())
    }

    /// Immediately removes payload, manifest, and any active multipart upload for a transfer.
    pub async fn purge_transfer(
        &self,
        transfer_id: &str,
        payload_key: &str,
        upload_id: Option<&str>,
    ) -> Result<()> {
        if let Some(uid) = upload_id {
            let _ = self.abort_multipart_upload(payload_key, uid).await;
        }
        let manifest_key = manifest_object_key(transfer_id);
        self.delete_object(payload_key).await?;
        self.delete_object(&manifest_key).await?;
        Ok(())
    }
}

/// Fetches a manifest or small object directly from a presigned/public URL without credentials.
pub async fn get_object_anonymous(http: &Client, url: &str) -> Result<Bytes> {
    let resp = http.get(url).send().await?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let msg = resp.text().await.unwrap_or_default();
        return Err(KordetError::StorageApi {
            status,
            message: msg,
        });
    }
    Ok(resp.bytes().await?)
}

/// Fetches an inclusive byte range (`Range: bytes=start-end`) from a presigned/public URL
/// without needing any bucket credentials.
pub async fn get_object_range_anonymous(
    http: &Client,
    url: &str,
    start: u64,
    end_inclusive: u64,
) -> Result<Bytes> {
    let range_val = format!("bytes={start}-{end_inclusive}");
    let resp = http.get(url).header(RANGE, range_val).send().await?;
    let status = resp.status().as_u16();
    if status != 200 && status != 206 {
        let msg = resp.text().await.unwrap_or_default();
        return Err(KordetError::StorageApi {
            status,
            message: msg,
        });
    }
    Ok(resp.bytes().await?)
}

/// Canonical object key for a transfer's JSON manifest.
pub fn manifest_object_key(transfer_id: &str) -> String {
    format!("transfers/{transfer_id}/manifest.json")
}

/// Canonical object key for a transfer's payload stream.
pub fn payload_object_key(transfer_id: &str, is_archive: bool) -> String {
    if is_archive {
        format!("transfers/{transfer_id}/payload.tar.kordet")
    } else {
        format!("transfers/{transfer_id}/payload.bin.kordet")
    }
}

/// Minimal dependency-free XML tag extractor for S3 `CreateMultipartUpload` responses.
pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rejects_r2_dev_endpoint() {
        let cfg = StorageConfig {
            endpoint: "https://pub-123456.r2.dev".into(),
            region: "auto".into(),
            bucket: "my-bucket".into(),
            access_key_id: "ak".into(),
            secret_access_key: "sk".into(),
            force_path_style: true,
            portal_base_url: None,
        };
        let err = cfg.validate().unwrap_err();
        assert!(matches!(err, KordetError::DisallowedEndpoint(_)));
    }

    #[test]
    fn test_accepts_direct_r2_and_localhost() {
        let r2 = StorageConfig {
            endpoint: "https://abc123.r2.cloudflarestorage.com".into(),
            region: "auto".into(),
            bucket: "kordet-transfers-1".into(),
            access_key_id: "ak".into(),
            secret_access_key: "sk".into(),
            force_path_style: true,
            portal_base_url: None,
        };
        assert!(r2.validate().is_ok());

        let local = StorageConfig {
            endpoint: "http://127.0.0.1:9000".into(),
            ..r2
        };
        assert!(local.validate().is_ok());
    }

    #[test]
    fn test_extract_upload_id_xml() {
        let xml = r#"<?xml version="1.0"?><InitiateMultipartUploadResult><UploadId>up-abc-123</UploadId></InitiateMultipartUploadResult>"#;
        assert_eq!(
            extract_xml_tag(xml, "UploadId").as_deref(),
            Some("up-abc-123")
        );
    }
}
