//! 1-click Cloudflare R2 setup client (bucket creation, CORS, lifecycle rules).

use crate::keychain::{Result, SetupError};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Default Cloudflare REST API v4 base URL.
pub const CLOUDFLARE_API_BASE: &str = "https://api.cloudflare.com/client/v4";

/// Pre-scoped Cloudflare API token creation URL requesting minimal `R2 Storage:Edit` permission.
pub const CLOUDFLARE_TOKEN_SETUP_URL: &str = "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22r2_storage%22%2C%22type%22%3A%22edit%22%7D%5D&name=Kordet%20BYO-R2";

/// Derives Cloudflare R2 S3-compatible credentials from a Cloudflare API token pair.
///
/// Per Cloudflare R2 documentation, `access_key_id` is the token ID and `secret_access_key`
/// is the lowercase hex SHA-256 digest of the token value.
pub fn derive_r2_s3_secret_from_token(api_token_value: &str) -> String {
    let digest = Sha256::digest(api_token_value.trim().as_bytes());
    hex::encode(digest)
}

/// Generates a unique dedicated bucket name (`kordet-transfers-<shortid>`).
pub fn generate_bucket_name() -> String {
    let short = Uuid::new_v4().simple().to_string();
    format!("kordet-transfers-{}", &short[..8])
}

/// Returns the direct Cloudflare R2 S3 API endpoint (never throttled `r2.dev`).
pub fn r2_s3_endpoint(account_id: &str) -> String {
    format!("https://{}.r2.cloudflarestorage.com", account_id.trim())
}

/// Result returned by [`R2SetupClient::provision_kordet_bucket`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionedBucket {
    pub account_id: String,
    pub bucket_name: String,
    pub endpoint: String,
    pub cors_applied: bool,
    pub lifecycle_applied: bool,
    pub expire_days: u32,
    pub abort_incomplete_hours: u32,
}

#[derive(Debug, Deserialize)]
struct CfResponse<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<CfError>,
    result: Option<T>,
}

#[derive(Debug, Deserialize)]
struct CfError {
    message: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CfAccount {
    pub id: String,
    pub name: String,
}

/// Cloudflare R2 automated setup client.
#[derive(Clone)]
pub struct R2SetupClient {
    http: Client,
    api_base: String,
    api_token: String,
}

impl R2SetupClient {
    /// Creates a client targeting the official Cloudflare API v4.
    pub fn new(api_token: impl Into<String>) -> Self {
        Self::with_base_url(CLOUDFLARE_API_BASE, api_token)
    }

    /// Creates a client with a custom API base URL (used for testing).
    pub fn with_base_url(api_base: impl Into<String>, api_token: impl Into<String>) -> Self {
        Self {
            http: Client::new(),
            api_base: api_base.into().trim_end_matches('/').to_string(),
            api_token: api_token.into(),
        }
    }

    /// Lists Cloudflare accounts accessible by the API token.
    pub async fn list_accounts(&self) -> Result<Vec<CfAccount>> {
        let url = format!("{}/accounts", self.api_base);
        let resp = self
            .http
            .get(url)
            .bearer_auth(&self.api_token)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let body: CfResponse<Vec<CfAccount>> = resp.json().await?;
        if !(200..300).contains(&status) || !body.success {
            return Err(cf_err(status, body.errors));
        }
        Ok(body.result.unwrap_or_default())
    }

    /// Creates an R2 bucket enforcing `Standard` storage class.
    pub async fn create_bucket(&self, account_id: &str, bucket_name: &str) -> Result<()> {
        let url = format!("{}/accounts/{account_id}/r2/buckets", self.api_base);
        let payload = json!({
            "name": bucket_name,
            "storageClass": "Standard",
        });
        let resp = self
            .http
            .post(url)
            .bearer_auth(&self.api_token)
            .json(&payload)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let body: CfResponse<serde_json::Value> = resp.json().await?;
        if !(200..300).contains(&status) || !body.success {
            return Err(cf_err(status, body.errors));
        }
        Ok(())
    }

    /// Applies the exact CORS policy required for browser/app ranged downloads & uploads.
    pub async fn apply_cors_policy(&self, account_id: &str, bucket_name: &str) -> Result<()> {
        let url = format!(
            "{}/accounts/{account_id}/r2/buckets/{bucket_name}/cors",
            self.api_base
        );
        let payload = json!({
            "rules": [
                {
                    "allowed": {
                        "origins": ["*"],
                        "methods": ["GET", "HEAD", "PUT", "DELETE"],
                        "headers": ["Content-Type", "Range", "Authorization", "x-amz-*"]
                    },
                    "exposeHeaders": ["ETag", "Content-Length", "Content-Range", "Accept-Ranges"],
                    "maxAgeSeconds": 86400
                }
            ]
        });
        let resp = self
            .http
            .put(url)
            .bearer_auth(&self.api_token)
            .json(&payload)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let body: CfResponse<serde_json::Value> = resp.json().await?;
        if !(200..300).contains(&status) || !body.success {
            return Err(cf_err(status, body.errors));
        }
        Ok(())
    }

    /// Configures R2 lifecycle rules:
    /// 1. Auto-delete completed transfer objects after `expire_days` (default 7 days).
    /// 2. Auto-abort incomplete multipart uploads after `abort_incomplete_hours` (default 48h).
    pub async fn apply_lifecycle_rules(
        &self,
        account_id: &str,
        bucket_name: &str,
        expire_days: u32,
        abort_incomplete_hours: u32,
    ) -> Result<()> {
        let url = format!(
            "{}/accounts/{account_id}/r2/buckets/{bucket_name}/lifecycle",
            self.api_base
        );
        let payload = json!({
            "rules": [
                {
                    "id": "kordet-auto-expire-transfers",
                    "enabled": true,
                    "conditions": {
                        "prefix": "transfers/"
                    },
                    "deleteObjectsTransition": {
                        "condition": {
                            "maxAge": expire_days * 86_400,
                            "type": "Age"
                        }
                    }
                },
                {
                    "id": "kordet-abort-incomplete-multiparts",
                    "enabled": true,
                    "conditions": {
                        "prefix": "transfers/"
                    },
                    "abortMultipartUploadsTransition": {
                        "condition": {
                            "maxAge": abort_incomplete_hours * 3_600,
                            "type": "Age"
                        }
                    }
                }
            ]
        });
        let resp = self
            .http
            .put(url)
            .bearer_auth(&self.api_token)
            .json(&payload)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let body: CfResponse<serde_json::Value> = resp.json().await?;
        if !(200..300).contains(&status) || !body.success {
            return Err(cf_err(status, body.errors));
        }
        Ok(())
    }

    /// Full 1-click provisioning sequence: creates dedicated bucket, applies CORS, and sets
    /// auto-expiry + incomplete multipart abort lifecycle rules.
    pub async fn provision_kordet_bucket(
        &self,
        account_id: &str,
        bucket_name: Option<&str>,
        expire_days: u32,
        abort_incomplete_hours: u32,
    ) -> Result<ProvisionedBucket> {
        let bucket = bucket_name
            .map(|s| s.to_string())
            .unwrap_or_else(generate_bucket_name);
        self.create_bucket(account_id, &bucket).await?;
        self.apply_cors_policy(account_id, &bucket).await?;
        self.apply_lifecycle_rules(account_id, &bucket, expire_days, abort_incomplete_hours)
            .await?;
        Ok(ProvisionedBucket {
            account_id: account_id.to_string(),
            bucket_name: bucket,
            endpoint: r2_s3_endpoint(account_id),
            cors_applied: true,
            lifecycle_applied: true,
            expire_days,
            abort_incomplete_hours,
        })
    }
}

fn cf_err(status: u16, errors: Vec<CfError>) -> SetupError {
    let msg = if errors.is_empty() {
        format!("Cloudflare API returned HTTP {status}")
    } else {
        errors
            .into_iter()
            .map(|e| e.message)
            .collect::<Vec<_>>()
            .join("; ")
    };
    SetupError::CloudflareApi {
        status,
        message: msg,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post, put};
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_provision_bucket_calls_create_cors_lifecycle() {
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let l1 = log.clone();
        let l2 = log.clone();
        let l3 = log.clone();

        let app = Router::new()
            .route(
                "/accounts",
                get(|| async {
                    Json(json!({"success": true, "result": [{"id": "acc-1", "name": "Studio"}]}))
                }),
            )
            .route(
                "/accounts/{acc}/r2/buckets",
                post(move || {
                    let l = l1.clone();
                    async move {
                        l.lock().unwrap().push("create".into());
                        Json(json!({"success": true, "result": {}}))
                    }
                }),
            )
            .route(
                "/accounts/{acc}/r2/buckets/{bucket}/cors",
                put(move || {
                    let l = l2.clone();
                    async move {
                        l.lock().unwrap().push("cors".into());
                        Json(json!({"success": true, "result": {}}))
                    }
                }),
            )
            .route(
                "/accounts/{acc}/r2/buckets/{bucket}/lifecycle",
                put(move || {
                    let l = l3.clone();
                    async move {
                        l.lock().unwrap().push("lifecycle".into());
                        Json(json!({"success": true, "result": {}}))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = R2SetupClient::with_base_url(format!("http://{addr}"), "cf-token");
        let accounts = client.list_accounts().await.unwrap();
        assert_eq!(accounts[0].id, "acc-1");

        let provisioned = client
            .provision_kordet_bucket("acc-1", Some("kordet-transfers-test"), 7, 48)
            .await
            .unwrap();
        assert!(provisioned.cors_applied);
        assert!(provisioned.lifecycle_applied);
        assert_eq!(
            provisioned.endpoint,
            "https://acc-1.r2.cloudflarestorage.com"
        );
        assert_eq!(*log.lock().unwrap(), vec!["create", "cors", "lifecycle"]);
    }

    #[test]
    fn test_derive_r2_secret_is_sha256_hex() {
        let secret = derive_r2_s3_secret_from_token("sample-token");
        assert_eq!(secret.len(), 64);
        assert!(secret.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
