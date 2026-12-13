use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

const LOGIN_RATE_LIMIT_MAX: usize = 10;
const LOGIN_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
pub(super) struct LoginRateLimiter {
    buckets: Mutex<HashMap<String, Vec<Instant>>>,
}

impl LoginRateLimiter {
    pub(super) fn check_and_record(&self, key: &str) -> bool {
        let now = Instant::now();
        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        let entry = map.entry(key.to_string()).or_default();
        entry.retain(|ts| now.duration_since(*ts) < LOGIN_RATE_LIMIT_WINDOW);
        if entry.len() >= LOGIN_RATE_LIMIT_MAX {
            return false;
        }
        entry.push(now);
        true
    }
}

pub(super) fn client_ip_key(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return first.to_string();
        }
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = real_ip.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown".to_string()
}
