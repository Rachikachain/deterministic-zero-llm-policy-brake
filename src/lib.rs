//! Deterministic zero-LLM fast-lane policy brake and combinadic scheduler.

#![forbid(unsafe_code)]

pub mod adapters;
pub mod combinadic;
pub mod falsification;
pub mod fast_lane;
pub mod gate;
pub mod policy;
pub mod receipt;

use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// Computes the raw 32-byte SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Returns milliseconds since the Unix epoch (or 0 if clock precedes epoch).
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Returns `true` if `text` contains common token/secret prefixes that must never be persisted.
pub fn contains_secret_pattern(text: &str) -> bool {
    if text.len() < 3 {
        return false;
    }
    let bytes = text.as_bytes();

    if text.contains('-') {
        if text.contains("sk-") {
            if ["sk-ant-", "sk-proj-", "sk-live-", "sk-svcacct-"]
                .iter()
                .any(|prefix| text.contains(prefix))
            {
                return true;
            }
            for (pos, _) in text.match_indices("sk-") {
                let boundary_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
                let rest = &bytes[pos + 3..];
                if boundary_ok && rest.len() >= 16 {
                    let tok_len = rest
                        .iter()
                        .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_' || **c == b'-')
                        .count();
                    if tok_len >= 16 {
                        let tok = &rest[..tok_len];
                        let has_digit = tok.iter().any(|c| c.is_ascii_digit());
                        let has_upper = tok.iter().any(|c| c.is_ascii_uppercase());
                        let has_lower = tok.iter().any(|c| c.is_ascii_lowercase());
                        if has_digit || (has_upper && has_lower) {
                            return true;
                        }
                    }
                }
            }
        }

        if text.contains("xox")
            && ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"]
                .iter()
                .any(|prefix| text.contains(prefix))
        {
            return true;
        }

        if text.contains("glpat-") || text.contains("pypi-") {
            return true;
        }

        if let Some(begin_pos) = text.find("-----BEGIN ") {
            if text[begin_pos + 11..].contains("PRIVATE KEY-----") {
                return true;
            }
        }

        if bytes.len() >= 16 {
            for (pos, _) in text.match_indices('-') {
                if pos >= 3
                    && pos + 13 <= bytes.len()
                    && bytes[pos - 3..pos + 13].eq_ignore_ascii_case(b"age-secret-key-1")
                {
                    return true;
                }
            }
        }
    }

    if text.contains('_') {
        if text.contains("gh")
            && ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
                .iter()
                .any(|prefix| text.contains(prefix))
        {
            return true;
        }
        if ["sk_live_", "rk_live_", "github_pat_", "hf_", "npm_"]
            .iter()
            .any(|prefix| text.contains(prefix))
        {
            return true;
        }
    }

    if text.contains('A') {
        if text.contains("AIzaSy") {
            return true;
        }
        for prefix in ["AKIA", "ASIA"] {
            if text.contains(prefix) {
                for (pos, _) in text.match_indices(prefix) {
                    let rest = &bytes[pos + 4..];
                    if rest.len() >= 16
                        && rest[..16]
                            .iter()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                    {
                        return true;
                    }
                }
            }
        }
    }

    false
}
