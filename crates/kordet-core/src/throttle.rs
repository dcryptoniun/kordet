//! Async token-bucket bandwidth rate limiter and human-readable rate parser.

use crate::error::{KordetError, Result};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// Parses bandwidth caps such as `"50MB"`, `"100MB/s"`, `"200Mbps"`, `"1.5GiB"`, or `"unlimited"`.
///
/// Returns `Ok(None)` for unlimited bandwidth, or `Ok(Some(bytes_per_sec))`.
pub fn parse_rate_bytes_per_sec(input: &str) -> Result<Option<u64>> {
    let raw = input.trim().to_ascii_lowercase();
    if raw.is_empty() || raw == "unlimited" || raw == "0" || raw == "none" {
        return Ok(None);
    }

    let cleaned = raw.trim_end_matches("/s").trim_end_matches("ps").trim();
    let split_idx = cleaned
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(cleaned.len());
    let (num_str, unit_str) = cleaned.split_at(split_idx);
    let value: f64 = num_str
        .trim()
        .parse()
        .map_err(|_| KordetError::InvalidRate(format!("cannot parse rate '{input}'")))?;
    if !value.is_finite() || value <= 0.0 {
        return Ok(None);
    }

    let unit = unit_str.trim();
    let bps = if raw.ends_with("bps") {
        // Bit rates (decimal SI).
        match unit {
            "" | "b" => value / 8.0,
            "k" | "kb" => value * 1_000.0 / 8.0,
            "m" | "mb" => value * 1_000_000.0 / 8.0,
            "g" | "gb" => value * 1_000_000_000.0 / 8.0,
            _ => {
                return Err(KordetError::InvalidRate(format!(
                    "unknown unit in '{input}'"
                )));
            }
        }
    } else {
        match unit {
            "" | "b" => value,
            "k" | "kb" => value * 1_000.0,
            "kib" => value * 1024.0,
            "m" | "mb" => value * 1_000_000.0,
            "mib" => value * 1024.0 * 1024.0,
            "g" | "gb" => value * 1_000_000_000.0,
            "gib" => value * 1024.0 * 1024.0 * 1024.0,
            _ => {
                return Err(KordetError::InvalidRate(format!(
                    "unknown unit in '{input}'"
                )));
            }
        }
    };

    Ok(Some((bps.round() as u64).max(1024)))
}

struct LimiterState {
    next_available: Instant,
}

/// Shared async rate limiter safe to clone across parallel upload/download worker lanes.
#[derive(Clone)]
pub struct BandwidthLimiter {
    bytes_per_sec: Option<u64>,
    state: Arc<Mutex<LimiterState>>,
}

impl BandwidthLimiter {
    /// Creates an unlimited bandwidth limiter.
    pub fn unlimited() -> Self {
        Self {
            bytes_per_sec: None,
            state: Arc::new(Mutex::new(LimiterState {
                next_available: Instant::now(),
            })),
        }
    }

    /// Creates a limiter capped at `bytes_per_sec` (or unlimited when `None` / `0`).
    pub fn new(bytes_per_sec: Option<u64>) -> Self {
        let cap = bytes_per_sec.filter(|&v| v > 0);
        Self {
            bytes_per_sec: cap,
            state: Arc::new(Mutex::new(LimiterState {
                next_available: Instant::now(),
            })),
        }
    }

    /// Returns the configured cap in bytes per second, if any.
    pub fn bytes_per_sec(&self) -> Option<u64> {
        self.bytes_per_sec
    }

    /// Waits until `bytes` worth of transfer budget are available.
    pub async fn acquire(&self, bytes: u64) {
        let Some(rate) = self.bytes_per_sec else {
            return;
        };
        if bytes == 0 {
            return;
        }
        let duration = Duration::from_secs_f64(bytes as f64 / rate as f64);
        let sleep_until = {
            let mut guard = self.state.lock().await;
            let now = Instant::now();
            let start = guard.next_available.max(now);
            guard.next_available = start + duration;
            start
        };
        let now = Instant::now();
        if sleep_until > now {
            tokio::time::sleep(sleep_until - now).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_rates() {
        assert_eq!(parse_rate_bytes_per_sec("unlimited").unwrap(), None);
        assert_eq!(parse_rate_bytes_per_sec("50MB").unwrap(), Some(50_000_000));
        assert_eq!(
            parse_rate_bytes_per_sec("50MiB/s").unwrap(),
            Some(50 * 1024 * 1024)
        );
        assert_eq!(
            parse_rate_bytes_per_sec("100Mbps").unwrap(),
            Some(12_500_000)
        );
    }
}
