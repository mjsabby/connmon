// src/util.rs
// Small shared utilities: time, query string parsing.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Convert a Windows FILETIME (100-ns intervals since 1601-01-01 UTC) to
/// unix-epoch ms (UTC).
pub fn filetime_to_ms(ft: u64) -> i64 {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    if ft < EPOCH_DIFF {
        return 0;
    }
    ((ft - EPOCH_DIFF) / 10_000) as i64
}
