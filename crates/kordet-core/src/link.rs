//! Zero-knowledge share link codec (`https://dl.kordet.app/t/<id>#k=<key>` and `kordet://...`).
//!
//! Encryption keys are **always** placed in the URL `#fragment`, which browsers never transmit
//! to HTTP servers or proxies.

use crate::crypto::EncryptionKey;
use crate::error::{KordetError, Result};
use url::Url;

/// Default receiver portal base URL for formatted links (can be overridden for self-hosting).
pub const DEFAULT_PORTAL_BASE_URL: &str = "https://dl.kordet.app";

/// Parsed components of a Kordet share link.
#[derive(Debug, Clone)]
pub struct ShareLink {
    pub transfer_id: String,
    /// Present only when the transfer is encrypted (`#k=<base64url>`).
    pub key: Option<EncryptionKey>,
    /// Optional portal base URL (`https://...`) when parsed from an HTTP(S) link.
    pub portal_base: Option<String>,
    /// Optional bucket/endpoint hint for direct receiver discovery (never contains credentials).
    pub bucket: Option<String>,
    pub endpoint: Option<String>,
}

impl ShareLink {
    /// Formats as an HTTPS share link with the decryption key strictly in the `#fragment`.
    pub fn to_https_url(&self, portal_base: Option<&str>) -> String {
        let base = portal_base
            .or(self.portal_base.as_deref())
            .unwrap_or(DEFAULT_PORTAL_BASE_URL)
            .trim_end_matches('/');
        let mut url = format!("{base}/t/{}", self.transfer_id);

        let mut query = Vec::new();
        if let Some(bucket) = &self.bucket {
            query.push(format!(
                "b={}",
                percent_encoding::utf8_percent_encode(bucket, percent_encoding::NON_ALPHANUMERIC)
            ));
        }
        if let Some(endpoint) = &self.endpoint {
            query.push(format!(
                "e={}",
                percent_encoding::utf8_percent_encode(endpoint, percent_encoding::NON_ALPHANUMERIC)
            ));
        }
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query.join("&"));
        }
        if let Some(key) = &self.key {
            url.push_str("#k=");
            url.push_str(&key.to_base64url());
        }
        url
    }

    /// Formats as a native `kordet://` deep link for desktop app handoff.
    pub fn to_deep_link(&self) -> String {
        let mut url = format!("kordet://t/{}", self.transfer_id);
        if let Some(key) = &self.key {
            url.push_str("#k=");
            url.push_str(&key.to_base64url());
        }
        url
    }

    /// Parses either `https://.../t/<id>#k=...`, `http://.../t/<id>#k=...`, or `kordet://t/<id>#k=...`.
    pub fn parse(raw: &str) -> Result<Self> {
        let parsed = Url::parse(raw.trim())
            .map_err(|e| KordetError::InvalidLink(format!("malformed URL: {e}")))?;

        let (transfer_id, portal_base) = match parsed.scheme() {
            "kordet" => {
                let path = parsed.path().trim_matches('/');
                let id = match parsed.host_str() {
                    Some("t") => path.to_string(),
                    Some(host) if !host.is_empty() && path.is_empty() => host.to_string(),
                    _ => {
                        return Err(KordetError::InvalidLink(
                            "expected kordet://t/<transfer-id>".into(),
                        ));
                    }
                };
                (id, None)
            }
            "http" | "https" => {
                let segments: Vec<&str> = parsed
                    .path_segments()
                    .map(|s| s.collect())
                    .unwrap_or_default();
                let id = match segments.as_slice() {
                    ["t", id] if !id.is_empty() => (*id).to_string(),
                    _ => {
                        return Err(KordetError::InvalidLink(
                            "expected /t/<transfer-id> path".into(),
                        ));
                    }
                };
                let origin = parsed.origin().ascii_serialization();
                (id, Some(origin))
            }
            other => {
                return Err(KordetError::InvalidLink(format!(
                    "unsupported scheme '{other}'"
                )));
            }
        };

        if transfer_id.is_empty()
            || !transfer_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(KordetError::InvalidLink(format!(
                "invalid transfer id '{transfer_id}'"
            )));
        }

        let mut key = None;
        if let Some(frag) = parsed.fragment() {
            for pair in frag.split('&') {
                if let Some(val) = pair.strip_prefix("k=")
                    && !val.is_empty()
                {
                    key = Some(EncryptionKey::from_base64url(val)?);
                }
            }
        }

        let mut bucket = None;
        let mut endpoint = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "b" => bucket = Some(v.into_owned()),
                "e" => endpoint = Some(v.into_owned()),
                _ => {}
            }
        }

        Ok(Self {
            transfer_id,
            key,
            portal_base,
            bucket,
            endpoint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_https_link_roundtrip_keeps_key_in_fragment() {
        let key = EncryptionKey::generate();
        let link = ShareLink {
            transfer_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            key: Some(key.clone()),
            portal_base: None,
            bucket: Some("kordet-transfers-ab12".into()),
            endpoint: None,
        };

        let formatted = link.to_https_url(None);
        assert!(formatted.starts_with("https://dl.kordet.app/t/550e8400-"));
        assert!(formatted.contains("#k="));
        let url = Url::parse(&formatted).unwrap();
        assert!(!url.path().contains(&key.to_base64url()));
        assert!(
            !url.query()
                .unwrap_or_default()
                .contains(&key.to_base64url())
        );

        let parsed = ShareLink::parse(&formatted).unwrap();
        assert_eq!(parsed.transfer_id, link.transfer_id);
        assert_eq!(parsed.bucket.as_deref(), Some("kordet-transfers-ab12"));
        assert_eq!(parsed.key.unwrap().as_bytes(), key.as_bytes());
    }

    #[test]
    fn test_deep_link_roundtrip() {
        let key = EncryptionKey::generate();
        let link = ShareLink {
            transfer_id: "abc_123-xyz".into(),
            key: Some(key.clone()),
            portal_base: None,
            bucket: None,
            endpoint: None,
        };
        let deep = link.to_deep_link();
        assert!(deep.starts_with("kordet://t/abc_123-xyz#k="));
        let parsed = ShareLink::parse(&deep).unwrap();
        assert_eq!(parsed.transfer_id, "abc_123-xyz");
        assert_eq!(parsed.key.unwrap().as_bytes(), key.as_bytes());
    }
}
