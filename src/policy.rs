//! Deterministic policy brakes, normalized BudgetUnit caps, Two-Party payload commitment
//! isolation, and 7-layer fail-closed readiness diagnostics.

use crate::{contains_secret_pattern, sha256_hex};
use serde::{Deserialize, Serialize};

/// Normalized task execution budget (`1.0` BudgetUnit = 10 tool units at `0.1` each).
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct BudgetUnit(pub f64);

impl BudgetUnit {
    pub const MAX_TASK_BUDGET: f64 = 1.0;
    pub const TOOL_UNIT_COST: f64 = 0.1;

    pub fn new(value: f64) -> Self {
        Self(value)
    }

    pub fn value(self) -> f64 {
        self.0
    }

    pub fn is_within_cap(self) -> bool {
        self.0.is_finite() && self.0 >= 0.0 && self.0 <= Self::MAX_TASK_BUDGET
    }
}

/// High-risk domains that always force an interactive human gate before execution.
pub const HUMAN_GATE_DOMAINS: [&str; 7] = [
    "security",
    "consensus",
    "monetary",
    "crypto",
    "mainnet",
    "human_submission",
    "bounty_disclosure",
];

/// Action class evaluated by the fast-lane brake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyAction {
    Read,
    Plan,
    Approval,
    Execute,
}

impl PolicyAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "Read",
            Self::Plan => "Plan",
            Self::Approval => "Approval",
            Self::Execute => "Execute",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "plan" => Some(Self::Plan),
            "approval" => Some(Self::Approval),
            "execute" => Some(Self::Execute),
            _ => None,
        }
    }
}

/// Two-Party sensitive-data protection posture using SHA-256 commitments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwoPartyPosture {
    pub input_commitment: String,
    pub payload_blind_mode: bool,
    pub raw_payload_exposed: bool,
    pub vault_isolated: bool,
}

impl TwoPartyPosture {
    /// Commits to sensitive input via SHA-256 without storing raw plaintext.
    pub fn from_party_b_bytes(party_b_input: &[u8], vault_isolated: bool) -> Self {
        Self {
            input_commitment: sha256_hex(party_b_input),
            payload_blind_mode: true,
            raw_payload_exposed: false,
            vault_isolated,
        }
    }

    pub fn is_safe(&self) -> bool {
        self.payload_blind_mode && !self.raw_payload_exposed && !self.input_commitment.is_empty()
    }
}

/// Outcome of the policy + BudgetUnit + Two-Party deterministic check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyVerdict {
    Allow,
    RequireHumanGate,
    DenyFailClosed,
}

impl PolicyVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::RequireHumanGate => "REQUIRE_HUMAN_GATE",
            Self::DenyFailClosed => "DENY_FAIL_CLOSED",
        }
    }
}

/// Decision emitted by deterministic policy evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub verdict: PolicyVerdict,
    pub allowed: bool,
    pub human_gate_triggered: bool,
    pub reason: String,
    pub budget_requested: BudgetUnit,
}

/// Evaluates action, domain, `BudgetUnit`, and Two-Party posture deterministically.
pub fn evaluate_policy(
    action: PolicyAction,
    domain: &str,
    budget_requested: BudgetUnit,
    posture: &TwoPartyPosture,
) -> PolicyDecision {
    if !posture.payload_blind_mode || posture.raw_payload_exposed {
        return PolicyDecision {
            verdict: PolicyVerdict::DenyFailClosed,
            allowed: false,
            human_gate_triggered: false,
            reason: "Two-Party invariant violated: raw payload exposure is disallowed".to_string(),
            budget_requested,
        };
    }
    if posture.input_commitment.trim().is_empty() {
        return PolicyDecision {
            verdict: PolicyVerdict::DenyFailClosed,
            allowed: false,
            human_gate_triggered: false,
            reason: "Missing SHA-256 input_commitment for Party B payload".to_string(),
            budget_requested,
        };
    }
    if contains_secret_pattern(&posture.input_commitment) {
        return PolicyDecision {
            verdict: PolicyVerdict::DenyFailClosed,
            allowed: false,
            human_gate_triggered: false,
            reason: "Party B input_commitment must be a hash commitment, not a raw secret"
                .to_string(),
            budget_requested,
        };
    }
    if !budget_requested.is_within_cap() {
        return PolicyDecision {
            verdict: PolicyVerdict::DenyFailClosed,
            allowed: false,
            human_gate_triggered: false,
            reason: format!(
                "BudgetUnit {:.3} exceeds hard cap {:.1}",
                budget_requested.value(),
                BudgetUnit::MAX_TASK_BUDGET
            ),
            budget_requested,
        };
    }

    let domain_norm = domain.trim().to_ascii_lowercase();
    let high_risk_domain = HUMAN_GATE_DOMAINS
        .iter()
        .any(|sensitive| domain_norm == *sensitive);

    if high_risk_domain && matches!(action, PolicyAction::Execute | PolicyAction::Approval) {
        return PolicyDecision {
            verdict: PolicyVerdict::RequireHumanGate,
            allowed: false,
            human_gate_triggered: true,
            reason: format!(
                "Domain '{domain_norm}' requires interactive human gate for {:?} action",
                action
            ),
            budget_requested,
        };
    }

    PolicyDecision {
        verdict: PolicyVerdict::Allow,
        allowed: true,
        human_gate_triggered: false,
        reason: "Policy, BudgetUnit cap, and Two-Party invariants satisfied".to_string(),
        budget_requested,
    }
}

/// Single critical-infrastructure readiness layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfrastructureLayer {
    pub layer: u8,
    pub name: String,
    pub passed: bool,
    pub status: String,
    pub detail: String,
}

/// Overall 7-layer fail-closed readiness summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroGapReport {
    pub overall_status: String,
    pub full_stack_pass: bool,
    pub layers_passed: usize,
    pub layers_total: usize,
    pub layers: Vec<InfrastructureLayer>,
}

/// Injectable host probe snapshot containing boolean readiness facts only (never secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProbe {
    pub cargo_present: bool,
    pub rustc_present: bool,
    pub clang_present: bool,
    pub bpf_fs_available: bool,
    pub sensor_object_present: bool,
    pub compaction_layer_wired: bool,
    pub settlement_guard_wired: bool,
    pub rpc_env_present: bool,
    pub payload_blind_mode: bool,
    pub vault_permissions_safe: bool,
    pub workspace_dotenv_absent: bool,
}

/// Evaluates all 7 critical-infrastructure layers, failing closed unless every layer is ready.
pub fn evaluate_zero_gap_stack(probe: &HostProbe) -> ZeroGapReport {
    let l1 = probe.cargo_present && probe.rustc_present;
    let l2 = probe.clang_present && probe.bpf_fs_available && probe.sensor_object_present;
    let l3 = probe.compaction_layer_wired;
    let l4 = true; // Eight-criterion fast lane compiled into crate
    let l5 = true; // Combinadic Q_n + C(30,6) + CreditLedger compiled into crate
    let l6 = probe.settlement_guard_wired && probe.rpc_env_present;
    let l7 = probe.payload_blind_mode && probe.vault_permissions_safe && probe.workspace_dotenv_absent;

    let layers = vec![
        InfrastructureLayer {
            layer: 1,
            name: "rust_toolchain".to_string(),
            passed: l1,
            status: if l1 { "READY" } else { "DEGRADED" }.to_string(),
            detail: format!("cargo={}, rustc={}", probe.cargo_present, probe.rustc_present),
        },
        InfrastructureLayer {
            layer: 2,
            name: "ebpf_sensor_toolchain".to_string(),
            passed: l2,
            status: if l2 { "READY" } else { "DEGRADED" }.to_string(),
            detail: format!(
                "clang={}, bpf_fs={}, sensor_obj={}",
                probe.clang_present, probe.bpf_fs_available, probe.sensor_object_present
            ),
        },
        InfrastructureLayer {
            layer: 3,
            name: "compaction_layer".to_string(),
            passed: l3,
            status: if l3 { "READY" } else { "DEGRADED" }.to_string(),
            detail: format!("compaction_layer_wired={}", probe.compaction_layer_wired),
        },
        InfrastructureLayer {
            layer: 4,
            name: "eight_criterion_fast_lane".to_string(),
            passed: l4,
            status: "READY".to_string(),
            detail: "8-criterion deterministic gate + SHA-256 certificate active".to_string(),
        },
        InfrastructureLayer {
            layer: 5,
            name: "combinadic_router_ledger".to_string(),
            passed: l5,
            status: "READY".to_string(),
            detail: "Gray-code Q_n + C(30,6)=593775 + $100/$50 CreditLedger active".to_string(),
        },
        InfrastructureLayer {
            layer: 6,
            name: "settlement_guard".to_string(),
            passed: l6,
            status: if l6 { "READY" } else { "DEGRADED" }.to_string(),
            detail: format!(
                "settlement_guard_wired={}, rpc_env_present={}",
                probe.settlement_guard_wired, probe.rpc_env_present
            ),
        },
        InfrastructureLayer {
            layer: 7,
            name: "two_party_vault_isolation".to_string(),
            passed: l7,
            status: if l7 { "READY" } else { "DEGRADED" }.to_string(),
            detail: format!(
                "payload_blind={}, vault_0600_safe={}, workspace_dotenv_absent={}",
                probe.payload_blind_mode,
                probe.vault_permissions_safe,
                probe.workspace_dotenv_absent
            ),
        },
    ];

    let layers_passed = layers.iter().filter(|l| l.passed).count();
    let layers_total = layers.len();
    let full_stack_pass = layers_passed == layers_total;
    let overall_status = if full_stack_pass {
        "FULL_STACK_PASS"
    } else {
        "DEGRADED_FAIL_CLOSED"
    }
    .to_string();

    ZeroGapReport {
        overall_status,
        full_stack_pass,
        layers_passed,
        layers_total,
        layers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_enforces_human_gate_budget_unit_and_two_party() {
        let posture = TwoPartyPosture::from_party_b_bytes(b"secret-party-b-input", true);
        let ok = evaluate_policy(PolicyAction::Read, "security", BudgetUnit::new(0.2), &posture);
        assert!(ok.allowed);

        let gated = evaluate_policy(
            PolicyAction::Execute,
            "mainnet",
            BudgetUnit::new(0.2),
            &posture,
        );
        assert_eq!(gated.verdict, PolicyVerdict::RequireHumanGate);
        assert!(!gated.allowed);

        let over_budget = evaluate_policy(
            PolicyAction::Execute,
            "general",
            BudgetUnit::new(1.1),
            &posture,
        );
        assert_eq!(over_budget.verdict, PolicyVerdict::DenyFailClosed);

        let bad_posture = TwoPartyPosture {
            raw_payload_exposed: true,
            ..posture
        };
        let blocked = evaluate_policy(
            PolicyAction::Read,
            "general",
            BudgetUnit::new(0.1),
            &bad_posture,
        );
        assert_eq!(blocked.verdict, PolicyVerdict::DenyFailClosed);
    }

    #[test]
    fn zero_gap_stack_fails_closed_when_any_layer_degraded() {
        let degraded = HostProbe {
            cargo_present: true,
            rustc_present: true,
            clang_present: true,
            bpf_fs_available: true,
            sensor_object_present: false,
            compaction_layer_wired: false,
            settlement_guard_wired: false,
            rpc_env_present: false,
            payload_blind_mode: true,
            vault_permissions_safe: true,
            workspace_dotenv_absent: true,
        };
        let report = evaluate_zero_gap_stack(&degraded);
        assert!(!report.full_stack_pass);
        assert_eq!(report.overall_status, "DEGRADED_FAIL_CLOSED");
        assert_eq!(report.layers_total, 7);

        let full_probe = HostProbe {
            cargo_present: true,
            rustc_present: true,
            clang_present: true,
            bpf_fs_available: true,
            sensor_object_present: true,
            compaction_layer_wired: true,
            settlement_guard_wired: true,
            rpc_env_present: true,
            payload_blind_mode: true,
            vault_permissions_safe: true,
            workspace_dotenv_absent: true,
        };
        let full = evaluate_zero_gap_stack(&full_probe);
        assert!(full.full_stack_pass);
        assert_eq!(full.overall_status, "FULL_STACK_PASS");
        assert_eq!(full.layers_passed, 7);
    }
}
