//! Zero-LLM deterministic fast-lane brake combining combinadic routing, eight-criterion
//! gate, falsification brake, policy/BudgetUnit checks, Two-Party commitment, and chained receipts.

use crate::combinadic::{find_workload, route_workload, CombinadicRoute, CreditLedger};
use crate::falsification::{
    resolve_falsification, FalsificationClaim, FalsificationDecision, FalsificationDisposition,
};
use crate::gate::{EightCriterionGate, EvidenceSignals, GateAssessment};
use crate::policy::{
    evaluate_policy, BudgetUnit, PolicyAction, PolicyDecision, PolicyVerdict, TwoPartyPosture,
};
use crate::receipt::{ChainedReceipt, ReceiptSeed};
use crate::{sha256_hex, unix_now_ms};
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Request evaluated on the deterministic zero-LLM fast lane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FastLaneRequest {
    pub workload_query: String,
    pub action: PolicyAction,
    pub domain: String,
    pub budget_requested: BudgetUnit,
    pub bulk_overflow: bool,
    pub est_api_cost_usd: f64,
    pub seed: String,
    pub evidence: EvidenceSignals,
    pub falsification_claim: FalsificationClaim,
    pub posture: TwoPartyPosture,
}

impl Default for FastLaneRequest {
    fn default() -> Self {
        Self {
            workload_query: "workload-01-router".to_string(),
            action: PolicyAction::Read,
            domain: "general".to_string(),
            budget_requested: BudgetUnit::new(0.2),
            bulk_overflow: false,
            est_api_cost_usd: 0.01,
            seed: "fast-lane-default".to_string(),
            evidence: EvidenceSignals::default(),
            falsification_claim: FalsificationClaim::default(),
            posture: TwoPartyPosture::from_party_b_bytes(b"party-b-sample", true),
        }
    }
}

/// Top-level fast-lane outcome. LLM invocation occurs strictly on `ESCALATE_LLM_AMBIGUOUS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BrakeVerdict {
    Allow,
    RequireHumanGate,
    EscalateLlmAmbiguous,
    DenyFailClosed,
}

impl BrakeVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::RequireHumanGate => "REQUIRE_HUMAN_GATE",
            Self::EscalateLlmAmbiguous => "ESCALATE_LLM_AMBIGUOUS",
            Self::DenyFailClosed => "DENY_FAIL_CLOSED",
        }
    }
}

/// Complete telemetry & cryptographic audit output of one fast-lane brake check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FastLaneDecision {
    pub verdict: BrakeVerdict,
    pub allowed: bool,
    pub llm_invoked: bool,
    pub escalated_to_llm: bool,
    pub latency_us: u64,
    pub latency_ms: f64,
    pub route: Option<CombinadicRoute>,
    pub policy: PolicyDecision,
    pub gate: Option<GateAssessment>,
    pub falsification: FalsificationDecision,
    pub receipt: ChainedReceipt,
}

/// Evaluates `req` through all deterministic gates with ZERO LLM calls on the fast path.
pub fn evaluate_fast_lane(
    req: &FastLaneRequest,
    ledger: &mut CreditLedger,
    receipt_seq: u64,
    prev_receipt_hash: &str,
) -> Result<FastLaneDecision, String> {
    let started = Instant::now();

    let policy = evaluate_policy(req.action, &req.domain, req.budget_requested, &req.posture);
    let falsification = resolve_falsification(&req.falsification_claim);

    let Some(workload) = find_workload(&req.workload_query) else {
        let elapsed_us = started.elapsed().as_micros() as u64;
        let receipt = ChainedReceipt::build(ReceiptSeed {
            seq: receipt_seq,
            prev_hash: prev_receipt_hash,
            timestamp_unix_ms: unix_now_ms(),
            workload_id: &req.workload_query,
            action: req.action.as_str(),
            decision: BrakeVerdict::DenyFailClosed.as_str(),
            reason: "Unknown workload query failed closed",
            gray_code: 0,
            stratum_k: 0,
            bipartite_color: 0,
            gate_certificate: "none",
            input_commitment: &req.posture.input_commitment,
        })?;
        return Ok(FastLaneDecision {
            verdict: BrakeVerdict::DenyFailClosed,
            allowed: false,
            llm_invoked: false,
            escalated_to_llm: false,
            latency_us: elapsed_us,
            latency_ms: elapsed_us as f64 / 1000.0,
            route: None,
            policy,
            gate: None,
            falsification,
            receipt,
        });
    };

    let gate = if workload.gate_required || policy.allowed {
        Some(EightCriterionGate::evaluate_evidence(&req.evidence))
    } else {
        None
    };

    let (verdict, reason): (BrakeVerdict, String) = match policy.verdict {
        PolicyVerdict::DenyFailClosed => (BrakeVerdict::DenyFailClosed, policy.reason.clone()),
        PolicyVerdict::RequireHumanGate => (BrakeVerdict::RequireHumanGate, policy.reason.clone()),
        PolicyVerdict::Allow => {
            if let Some(assessment) = gate
                .as_ref()
                .filter(|a| workload.gate_required && !a.passed)
            {
                (
                    BrakeVerdict::DenyFailClosed,
                    format!(
                        "Eight-criterion gate failed (mean={:.3}, hard_failures={:?})",
                        assessment.weighted_mean, assessment.failed_hard_gates
                    ),
                )
            } else if falsification.disposition == FalsificationDisposition::FastBrakeDeny {
                (BrakeVerdict::DenyFailClosed, falsification.reason.clone())
            } else if falsification.llm_escalation_required {
                (
                    BrakeVerdict::EscalateLlmAmbiguous,
                    falsification.reason.clone(),
                )
            } else {
                (
                    BrakeVerdict::Allow,
                    "Fast-lane deterministic checks passed with zero LLM calls".to_string(),
                )
            }
        }
    };

    // Charge the caller's CreditLedger ONLY when deterministic gates allow execution.
    let route = if verdict == BrakeVerdict::Allow {
        route_workload(
            workload,
            &req.seed,
            req.bulk_overflow,
            req.est_api_cost_usd,
            ledger,
        )
    } else {
        let mut preview_ledger = *ledger;
        route_workload(
            workload,
            &req.seed,
            req.bulk_overflow,
            req.est_api_cost_usd,
            &mut preview_ledger,
        )
    };

    let cert = gate
        .as_ref()
        .map(|a| a.certificate.clone())
        .unwrap_or_else(|| sha256_hex(b"gate-not-required"));

    let receipt = ChainedReceipt::build(ReceiptSeed {
        seq: receipt_seq,
        prev_hash: prev_receipt_hash,
        timestamp_unix_ms: unix_now_ms(),
        workload_id: &route.workload_slug,
        action: req.action.as_str(),
        decision: verdict.as_str(),
        reason: &reason,
        gray_code: route.gray_code,
        stratum_k: route.stratum_k,
        bipartite_color: route.bipartite_color,
        gate_certificate: &cert,
        input_commitment: &req.posture.input_commitment,
    })?;

    let elapsed_us = started.elapsed().as_micros() as u64;
    let escalated_to_llm = verdict == BrakeVerdict::EscalateLlmAmbiguous;
    let allowed = verdict == BrakeVerdict::Allow;

    Ok(FastLaneDecision {
        verdict,
        allowed,
        llm_invoked: false,
        escalated_to_llm,
        latency_us: elapsed_us,
        latency_ms: elapsed_us as f64 / 1000.0,
        route: Some(route),
        policy,
        gate,
        falsification,
        receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::{verify_receipt_chain, GENESIS_HASH};

    #[test]
    fn fast_lane_allows_valid_request_with_zero_llm_calls_and_chained_receipts() {
        let mut ledger = CreditLedger::default();
        let req0 = FastLaneRequest::default();
        let d0 = evaluate_fast_lane(&req0, &mut ledger, 0, GENESIS_HASH).expect("d0");
        assert!(d0.allowed);
        assert!(!d0.llm_invoked);
        assert!(!d0.escalated_to_llm);

        let mut req1 = FastLaneRequest {
            workload_query: "workload-07-rpc".to_string(),
            falsification_claim: FalsificationClaim {
                ambiguous: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let d1 = evaluate_fast_lane(&req1, &mut ledger, 1, &d0.receipt.receipt_hash).expect("d1");
        assert_eq!(d1.verdict, BrakeVerdict::EscalateLlmAmbiguous);
        assert!(d1.escalated_to_llm);
        assert!(!d1.llm_invoked);

        req1.workload_query = "unknown-workload".to_string();
        let d2 = evaluate_fast_lane(&req1, &mut ledger, 2, &d1.receipt.receipt_hash).expect("d2");
        assert_eq!(d2.verdict, BrakeVerdict::DenyFailClosed);

        verify_receipt_chain(&[d0.receipt, d1.receipt, d2.receipt]).expect("valid 3-step chain");
    }
}
