//! Deterministic eight-criterion falsifiability gate and SHA-256 certificate generator.

use crate::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Minimum weighted mean required to pass the eight-criterion gate.
pub const GATE_MEAN_MIN: f64 = 0.55;
/// Minimum score required on hard-gated criteria (`evidence_grounding`, `falsifiability`).
pub const GATE_HARD_MIN: f64 = 0.50;

/// Recognized epistemic-limit disclosure markers.
pub const LIMITS_MARKERS: [&str; 8] = [
    "unknown",
    "limit",
    "uncertain",
    "cannot verify",
    "no se",
    "no sé",
    "límite",
    "no puedo verificar",
];

/// Specification of one gate criterion and its weight/hard-gate role.
#[derive(Debug, Clone, Copy)]
pub struct CriterionSpec {
    pub name: &'static str,
    pub weight: f64,
    pub hard_gate: bool,
}

/// Canonical 8 weighted structural criteria.
pub const GATE_CRITERIA: [CriterionSpec; 8] = [
    CriterionSpec {
        name: "evidence_grounding",
        weight: 2.0,
        hard_gate: true,
    },
    CriterionSpec {
        name: "coherence",
        weight: 1.0,
        hard_gate: false,
    },
    CriterionSpec {
        name: "falsifiability",
        weight: 2.0,
        hard_gate: true,
    },
    CriterionSpec {
        name: "alternatives",
        weight: 1.0,
        hard_gate: false,
    },
    CriterionSpec {
        name: "assumptions",
        weight: 1.0,
        hard_gate: false,
    },
    CriterionSpec {
        name: "relevance",
        weight: 1.0,
        hard_gate: false,
    },
    CriterionSpec {
        name: "uncertainty_invariants",
        weight: 1.5,
        hard_gate: false,
    },
    CriterionSpec {
        name: "scope_limits",
        weight: 1.5,
        hard_gate: false,
    },
];

/// Deterministic structural evidence used on the zero-LLM fast lane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceSignals {
    pub has_empirical_grounding: bool,
    pub has_falsifiable_test: bool,
    pub context_coherent: bool,
    pub latency_within_budget: bool,
    pub constraints_respected: bool,
    pub explicit_limits_text: String,
    pub ownership_bounded: bool,
}

impl Default for EvidenceSignals {
    fn default() -> Self {
        Self {
            has_empirical_grounding: true,
            has_falsifiable_test: true,
            context_coherent: true,
            latency_within_budget: true,
            constraints_respected: true,
            explicit_limits_text: "known limit: deterministic fast-lane gate check".to_string(),
            ownership_bounded: true,
        }
    }
}

/// Output verdict and SHA-256 certificate from the eight-criterion gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateAssessment {
    pub verdict: String,
    pub passed: bool,
    pub weighted_mean: f64,
    pub limits_declared: bool,
    pub failed_hard_gates: Vec<String>,
    pub scores: BTreeMap<String, f64>,
    pub certificate: String,
}

/// Stateless evaluator handle for the eight-criterion gate.
#[derive(Debug, Default, Clone, Copy)]
pub struct EightCriterionGate;

impl EightCriterionGate {
    /// Evaluates explicit 8-criterion scores plus limits disclosure text.
    pub fn evaluate_scores(
        raw_scores: &BTreeMap<String, f64>,
        limits_text: &str,
    ) -> GateAssessment {
        evaluate_scores(raw_scores, limits_text)
    }

    /// Evaluates deterministic structural evidence signals with zero LLM calls.
    pub fn evaluate_evidence(signals: &EvidenceSignals) -> GateAssessment {
        evaluate_evidence(signals)
    }
}

/// 2D incompressible PDE thresholds.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct PdeThresholds {
    pub div_tol: f64,
    pub energy_residual_tol: f64,
    pub cfl_max: f64,
}

impl Default for PdeThresholds {
    fn default() -> Self {
        Self {
            div_tol: 1e-6,
            energy_residual_tol: 1e-8,
            cfl_max: 1.0,
        }
    }
}

/// Result of deterministic PDE invariant verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdeCheckResult {
    pub passed: bool,
    pub status: String,
    pub div_norm: f64,
    pub energy_residual: f64,
    pub cfl: f64,
}

#[derive(Serialize)]
struct CertInvariants {
    mean: f64,
}

#[derive(Serialize)]
struct CertParams<'a> {
    scores: &'a BTreeMap<String, f64>,
    verdict: &'a str,
}

#[derive(Serialize)]
struct CertPayload<'a> {
    invariants: CertInvariants,
    model: &'static str,
    params: CertParams<'a>,
}

fn round6(value: f64) -> f64 {
    let r = (value * 1_000_000.0).round() / 1_000_000.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|win| win.eq_ignore_ascii_case(needle))
}

/// Returns `true` if `text` discloses an explicit epistemic limit or uncertainty marker.
pub fn has_limits_marker(text: &str) -> bool {
    let bytes = text.as_bytes();
    if text.is_ascii() {
        return [
            b"unknown".as_slice(),
            b"limit",
            b"uncertain",
            b"cannot verify",
            b"no se",
            b"no puedo verificar",
        ]
        .iter()
        .any(|needle| contains_ascii_ignore_case(bytes, needle));
    }
    let lower = text.to_lowercase();
    LIMITS_MARKERS.iter().any(|marker| lower.contains(marker))
}

fn score_criterion(signals: &EvidenceSignals, limits_ok: bool, name: &str) -> f64 {
    match name {
        "evidence_grounding" => {
            if signals.has_empirical_grounding {
                0.85
            } else {
                0.20
            }
        }
        "coherence" => {
            if signals.context_coherent {
                0.80
            } else {
                0.30
            }
        }
        "falsifiability" => {
            if signals.has_falsifiable_test {
                0.85
            } else {
                0.20
            }
        }
        "alternatives" => {
            if signals.latency_within_budget {
                0.90
            } else {
                0.35
            }
        }
        "assumptions" => {
            if signals.constraints_respected {
                0.85
            } else {
                0.25
            }
        }
        "relevance" => {
            if signals.context_coherent && signals.constraints_respected {
                0.80
            } else {
                0.35
            }
        }
        "uncertainty_invariants" => {
            if limits_ok {
                0.85
            } else {
                0.40
            }
        }
        "scope_limits" => {
            if signals.ownership_bounded && limits_ok {
                0.85
            } else {
                0.35
            }
        }
        _ => 0.0,
    }
}

/// Derives canonical 8-criterion scores deterministically from structural fast-lane signals.
pub fn score_evidence(signals: &EvidenceSignals) -> BTreeMap<String, f64> {
    let limits_ok = has_limits_marker(&signals.explicit_limits_text);
    let mut scores = BTreeMap::new();
    for spec in GATE_CRITERIA {
        scores.insert(
            spec.name.to_string(),
            score_criterion(signals, limits_ok, spec.name),
        );
    }
    scores
}

fn build_assessment_from_iter(
    mut lookup: impl FnMut(&'static str) -> f64,
    limits_declared: bool,
) -> GateAssessment {
    let mut scores = BTreeMap::new();
    let mut weighted_sum = 0.0;
    let mut total_weight = 0.0;
    let mut failed_hard_gates = Vec::new();

    for spec in GATE_CRITERIA {
        let raw = lookup(spec.name);
        let clamped = if raw.is_finite() {
            raw.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let rounded = round6(clamped);
        scores.insert(spec.name.to_string(), rounded);
        weighted_sum += rounded * spec.weight;
        total_weight += spec.weight;
        if spec.hard_gate && rounded < GATE_HARD_MIN {
            failed_hard_gates.push(spec.name.to_string());
        }
    }

    let weighted_mean = round6(weighted_sum / total_weight);
    let passed = weighted_mean >= GATE_MEAN_MIN && failed_hard_gates.is_empty() && limits_declared;
    let verdict = if passed { "PASS" } else { "FAIL" }.to_string();

    let payload = CertPayload {
        invariants: CertInvariants {
            mean: weighted_mean,
        },
        model: "eight-criterion-gate",
        params: CertParams {
            scores: &scores,
            verdict: &verdict,
        },
    };
    let canonical_json =
        serde_json::to_string(&payload).expect("certificate JSON serialization cannot fail");
    let certificate = sha256_hex(canonical_json.as_bytes());

    GateAssessment {
        verdict,
        passed,
        weighted_mean,
        limits_declared,
        failed_hard_gates,
        scores,
        certificate,
    }
}

/// Evaluates explicit 8-criterion scores plus limits text and emits a SHA-256 certificate.
pub fn evaluate_scores(raw_scores: &BTreeMap<String, f64>, limits_text: &str) -> GateAssessment {
    let limits_declared = has_limits_marker(limits_text);
    build_assessment_from_iter(
        |name| raw_scores.get(name).copied().unwrap_or(0.0),
        limits_declared,
    )
}

/// Evaluates deterministic evidence signals with zero LLM calls.
pub fn evaluate_evidence(signals: &EvidenceSignals) -> GateAssessment {
    let limits_ok = has_limits_marker(&signals.explicit_limits_text);
    build_assessment_from_iter(|name| score_criterion(signals, limits_ok, name), limits_ok)
}

/// Evaluates 2D PDE invariants against `PdeThresholds` deterministically.
pub fn verify_pde_invariants(
    div_norm: f64,
    energy_residual: f64,
    cfl: f64,
    thresholds: PdeThresholds,
) -> PdeCheckResult {
    let passed = div_norm.is_finite()
        && energy_residual.is_finite()
        && cfl.is_finite()
        && div_norm <= thresholds.div_tol
        && energy_residual <= thresholds.energy_residual_tol
        && cfl <= thresholds.cfl_max;
    let status = if passed { "PASS" } else { "FAIL_PHYSICS" }.to_string();
    PdeCheckResult {
        passed,
        status,
        div_norm,
        energy_residual,
        cfl,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strong_evidence_passes_with_stable_sha256_certificate() {
        let signals = EvidenceSignals::default();
        let a = EightCriterionGate::evaluate_evidence(&signals);
        let b = EightCriterionGate::evaluate_evidence(&signals);
        assert!(a.passed);
        assert_eq!(a.verdict, "PASS");
        assert_eq!(a.certificate, b.certificate);
        assert_eq!(a.certificate.len(), 64);
        assert!(a.weighted_mean >= GATE_MEAN_MIN);
    }

    #[test]
    fn missing_hard_gate_or_limits_fails_closed() {
        let missing_fals = EvidenceSignals {
            has_falsifiable_test: false,
            ..Default::default()
        };
        let res = EightCriterionGate::evaluate_evidence(&missing_fals);
        assert!(!res.passed);
        assert_eq!(res.failed_hard_gates, vec!["falsifiability".to_string()]);

        let no_limits = EvidenceSignals {
            explicit_limits_text: "100 percent guaranteed".to_string(),
            ..Default::default()
        };
        let res2 = EightCriterionGate::evaluate_evidence(&no_limits);
        assert!(!res2.passed);
        assert!(!res2.limits_declared);
    }

    #[test]
    fn pde_invariants_enforce_exact_tolerances() {
        let th = PdeThresholds::default();
        assert!(verify_pde_invariants(5e-7, 5e-9, 0.9, th).passed);
        assert!(!verify_pde_invariants(2e-6, 5e-9, 0.9, th).passed);
        assert!(!verify_pde_invariants(5e-7, 2e-8, 0.9, th).passed);
        assert!(!verify_pde_invariants(5e-7, 5e-9, 1.05, th).passed);
    }
}
