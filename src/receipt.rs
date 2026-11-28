//! Chained SHA-256 audit receipt log (`ChainedReceipt`) and integrity verification.

use crate::{contains_secret_pattern, sha256_hex};
use serde::{Deserialize, Serialize};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Parameters used to mint one `ChainedReceipt`.
#[derive(Debug, Clone)]
pub struct ReceiptSeed<'a> {
    pub seq: u64,
    pub prev_hash: &'a str,
    pub timestamp_unix_ms: u64,
    pub workload_id: &'a str,
    pub action: &'a str,
    pub decision: &'a str,
    pub reason: &'a str,
    pub gray_code: u32,
    pub stratum_k: u32,
    pub bipartite_color: u8,
    pub gate_certificate: &'a str,
    pub input_commitment: &'a str,
}

/// Cryptographically chained audit receipt for one fast-lane brake decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainedReceipt {
    pub seq: u64,
    pub prev_hash: String,
    pub timestamp_unix_ms: u64,
    pub workload_id: String,
    pub action: String,
    pub decision: String,
    pub reason: String,
    pub gray_code: u32,
    pub stratum_k: u32,
    pub bipartite_color: u8,
    pub gate_certificate: String,
    pub input_commitment: String,
    pub receipt_hash: String,
}

#[derive(Serialize)]
struct ReceiptHashBody<'a> {
    seq: u64,
    prev_hash: &'a str,
    timestamp_unix_ms: u64,
    workload_id: &'a str,
    action: &'a str,
    decision: &'a str,
    reason: &'a str,
    gray_code: u32,
    stratum_k: u32,
    bipartite_color: u8,
    gate_certificate: &'a str,
    input_commitment: &'a str,
}

fn compute_receipt_hash(body: &ReceiptHashBody<'_>) -> String {
    let serialized = serde_json::to_string(body).expect("receipt body serialization cannot fail");
    sha256_hex(serialized.as_bytes())
}

impl ChainedReceipt {
    /// Builds a `ChainedReceipt`, failing closed if a secret pattern is detected in any field.
    pub fn build(seed: ReceiptSeed<'_>) -> Result<Self, String> {
        if [
            seed.reason,
            seed.workload_id,
            seed.action,
            seed.decision,
            seed.gate_certificate,
            seed.input_commitment,
            seed.prev_hash,
        ]
        .iter()
        .any(|field| contains_secret_pattern(field))
        {
            return Err("Secret-like pattern rejected from ChainedReceipt payload".to_string());
        }
        let body = ReceiptHashBody {
            seq: seed.seq,
            prev_hash: seed.prev_hash,
            timestamp_unix_ms: seed.timestamp_unix_ms,
            workload_id: seed.workload_id,
            action: seed.action,
            decision: seed.decision,
            reason: seed.reason,
            gray_code: seed.gray_code,
            stratum_k: seed.stratum_k,
            bipartite_color: seed.bipartite_color,
            gate_certificate: seed.gate_certificate,
            input_commitment: seed.input_commitment,
        };
        let receipt_hash = compute_receipt_hash(&body);
        Ok(Self {
            seq: seed.seq,
            prev_hash: seed.prev_hash.to_string(),
            timestamp_unix_ms: seed.timestamp_unix_ms,
            workload_id: seed.workload_id.to_string(),
            action: seed.action.to_string(),
            decision: seed.decision.to_string(),
            reason: seed.reason.to_string(),
            gray_code: seed.gray_code,
            stratum_k: seed.stratum_k,
            bipartite_color: seed.bipartite_color,
            gate_certificate: seed.gate_certificate.to_string(),
            input_commitment: seed.input_commitment.to_string(),
            receipt_hash,
        })
    }

    /// Recomputes and returns this receipt's expected SHA-256 hash.
    pub fn recompute_hash(&self) -> String {
        compute_receipt_hash(&ReceiptHashBody {
            seq: self.seq,
            prev_hash: &self.prev_hash,
            timestamp_unix_ms: self.timestamp_unix_ms,
            workload_id: &self.workload_id,
            action: &self.action,
            decision: &self.decision,
            reason: &self.reason,
            gray_code: self.gray_code,
            stratum_k: self.stratum_k,
            bipartite_color: self.bipartite_color,
            gate_certificate: &self.gate_certificate,
            input_commitment: &self.input_commitment,
        })
    }
}

/// Verifies contiguous `seq`, `prev_hash` linkage, secret absence, and `receipt_hash` digests.
pub fn verify_receipt_chain(receipts: &[ChainedReceipt]) -> Result<(), String> {
    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, receipt) in receipts.iter().enumerate() {
        if receipt.seq != idx as u64 {
            return Err(format!(
                "Receipt sequence mismatch at index {idx}: expected {idx}, got {}",
                receipt.seq
            ));
        }
        if [
            receipt.reason.as_str(),
            receipt.workload_id.as_str(),
            receipt.action.as_str(),
            receipt.decision.as_str(),
            receipt.gate_certificate.as_str(),
            receipt.input_commitment.as_str(),
            receipt.prev_hash.as_str(),
        ]
        .iter()
        .any(|field| contains_secret_pattern(field))
        {
            return Err(format!(
                "Secret-like pattern detected in ChainedReceipt at index {idx} (seq {})",
                receipt.seq
            ));
        }
        if receipt.prev_hash != expected_prev {
            return Err(format!(
                "Receipt chain broken at index {idx} (seq {}): prev_hash mismatch",
                receipt.seq
            ));
        }
        let expected_hash = receipt.recompute_hash();
        if receipt.receipt_hash != expected_hash {
            return Err(format!(
                "Receipt integrity failed at index {idx} (seq {}): hash mismatch",
                receipt.seq
            ));
        }
        expected_prev = receipt.receipt_hash.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_chain_verifies_and_detects_tampering() {
        let r0 = ChainedReceipt::build(ReceiptSeed {
            seq: 0,
            prev_hash: GENESIS_HASH,
            timestamp_unix_ms: 1_700_000_000_000,
            workload_id: "workload-01-router",
            action: "Read",
            decision: "ALLOW",
            reason: "fast lane ok",
            gray_code: 1,
            stratum_k: 1,
            bipartite_color: 1,
            gate_certificate: "abc",
            input_commitment: "def",
        })
        .expect("build r0");

        let r1 = ChainedReceipt::build(ReceiptSeed {
            seq: 1,
            prev_hash: &r0.receipt_hash,
            timestamp_unix_ms: 1_700_000_000_010,
            workload_id: "workload-07-rpc",
            action: "Execute",
            decision: "DENY_FAIL_CLOSED",
            reason: "budget exceeded",
            gray_code: 4,
            stratum_k: 1,
            bipartite_color: 1,
            gate_certificate: "ghi",
            input_commitment: "jkl",
        })
        .expect("build r1");

        verify_receipt_chain(&[r0.clone(), r1.clone()]).expect("valid chain");

        let mut tampered = r1;
        tampered.decision = "ALLOW".to_string();
        assert!(verify_receipt_chain(&[r0, tampered]).is_err());
    }

    #[test]
    fn receipt_rejects_secret_patterns() {
        let err = ChainedReceipt::build(ReceiptSeed {
            seq: 0,
            prev_hash: GENESIS_HASH,
            timestamp_unix_ms: 1,
            workload_id: "workload-07-rpc",
            action: "Read",
            decision: "ALLOW",
            reason: concat!("leaked sk-", "ant-notreal"),
            gray_code: 4,
            stratum_k: 1,
            bipartite_color: 1,
            gate_certificate: "a",
            input_commitment: "b",
        });
        assert!(err.is_err());
    }
}
