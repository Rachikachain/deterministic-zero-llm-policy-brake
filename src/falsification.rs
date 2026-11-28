//! Deterministic falsification commitment verification and zero-LLM escalation brake.

use crate::sha256_hex;
use serde::{Deserialize, Serialize};

/// Hypothesis/action claim checked deterministically before any LLM escalation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalsificationClaim {
    pub hypothesis: String,
    pub falsification_condition: String,
    pub deterministic_checks_passed: bool,
    pub ambiguous: bool,
}

impl Default for FalsificationClaim {
    fn default() -> Self {
        Self {
            hypothesis: "Fast-lane action complies with eight-criterion gate and budget bounds"
                .to_string(),
            falsification_condition:
                "Reject if hard gate < 0.50, mean < 0.55, or budget > 1.0 unit".to_string(),
            deterministic_checks_passed: true,
            ambiguous: false,
        }
    }
}

/// Fast-lane resolution outcome enforcing LLM invocation strictly on explicit ambiguity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FalsificationDisposition {
    FastPass,
    FastBrakeDeny,
    EscalateToLlm,
}

impl FalsificationDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FastPass => "FAST_PASS",
            Self::FastBrakeDeny => "FAST_BRAKE_DENY",
            Self::EscalateToLlm => "ESCALATE_TO_LLM_AMBIGUOUS",
        }
    }
}

/// Verifiable commitment manifest and deterministic resolution decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalsificationDecision {
    pub manifest_hash: String,
    pub disposition: FalsificationDisposition,
    pub disposition_label: String,
    pub llm_escalation_required: bool,
    pub reason: String,
}

/// Resolves `claim` deterministically with zero LLM calls unless `claim.ambiguous` is true.
pub fn resolve_falsification(claim: &FalsificationClaim) -> FalsificationDecision {
    let manifest_input = format!(
        "hypothesis={}\nfalsification={}",
        claim.hypothesis.trim(),
        claim.falsification_condition.trim()
    );
    let manifest_hash = sha256_hex(manifest_input.as_bytes());

    if claim.hypothesis.trim().is_empty() || claim.falsification_condition.trim().is_empty() {
        return FalsificationDecision {
            manifest_hash,
            disposition: FalsificationDisposition::FastBrakeDeny,
            disposition_label: FalsificationDisposition::FastBrakeDeny.as_str().to_string(),
            llm_escalation_required: false,
            reason: "Missing hypothesis or falsification condition".to_string(),
        };
    }

    if !claim.deterministic_checks_passed {
        return FalsificationDecision {
            manifest_hash,
            disposition: FalsificationDisposition::FastBrakeDeny,
            disposition_label: FalsificationDisposition::FastBrakeDeny.as_str().to_string(),
            llm_escalation_required: false,
            reason: "Deterministic falsification check failed".to_string(),
        };
    }

    if claim.ambiguous {
        return FalsificationDecision {
            manifest_hash,
            disposition: FalsificationDisposition::EscalateToLlm,
            disposition_label: FalsificationDisposition::EscalateToLlm.as_str().to_string(),
            llm_escalation_required: true,
            reason: "Explicit ambiguity flagged; escalating off fast lane".to_string(),
        };
    }

    FalsificationDecision {
        manifest_hash,
        disposition: FalsificationDisposition::FastPass,
        disposition_label: FalsificationDisposition::FastPass.as_str().to_string(),
        llm_escalation_required: false,
        reason: "Deterministic falsification check verified with zero LLM calls".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_lane_never_escalates_unless_explicitly_ambiguous() {
        let ok = resolve_falsification(&FalsificationClaim::default());
        assert_eq!(ok.disposition, FalsificationDisposition::FastPass);
        assert!(!ok.llm_escalation_required);

        let fail = resolve_falsification(&FalsificationClaim {
            deterministic_checks_passed: false,
            ..Default::default()
        });
        assert_eq!(fail.disposition, FalsificationDisposition::FastBrakeDeny);
        assert!(!fail.llm_escalation_required);

        let ambig = resolve_falsification(&FalsificationClaim {
            ambiguous: true,
            ..Default::default()
        });
        assert_eq!(ambig.disposition, FalsificationDisposition::EscalateToLlm);
        assert!(ambig.llm_escalation_required);
    }
}
