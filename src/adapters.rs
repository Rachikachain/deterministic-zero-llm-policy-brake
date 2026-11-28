//! Deterministic fail-closed multi-adapter specification registry (`AdapterRegistry`).
//!
//! Records honest availability states (`UN_TRAINED_LOCAL_SPEC`, `REMOTE_REGISTRY_PRIVATE`,
//! `TEMPLATE_REFERENCE_ONLY`, `REMOTE_UNINSPECTED`, `MISSING_ARTIFACT_BLOB`) without
//! fabricating local adapter weights or claiming empirical improvements over base models.

use crate::combinadic::{CombinadicRoute, CreditLedger};
use crate::sha256_hex;
use serde::{Deserialize, Serialize};

/// Honest availability state of a tracked LoRA/PEFT adapter specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdapterAvailability {
    UnTrainedLocalSpec,
    RemoteRegistryPrivate,
    TemplateReferenceOnly,
    RemoteUninspected,
    MissingArtifactBlob,
}

impl AdapterAvailability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnTrainedLocalSpec => "UN_TRAINED_LOCAL_SPEC",
            Self::RemoteRegistryPrivate => "REMOTE_REGISTRY_PRIVATE",
            Self::TemplateReferenceOnly => "TEMPLATE_REFERENCE_ONLY",
            Self::RemoteUninspected => "REMOTE_UNINSPECTED",
            Self::MissingArtifactBlob => "MISSING_ARTIFACT_BLOB",
        }
    }
}

/// Canonical multi-adapter role identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterRole {
    GateFast,
    PhysicsCheck,
    RouterChild,
    SecurityTriage,
    PackagingTemplate,
    FormalVerifier,
    WorkerAdapter,
}

impl AdapterRole {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gate_fast" | "gate" => Some(Self::GateFast),
            "physics_check" | "physics" => Some(Self::PhysicsCheck),
            "router_child" | "router" | "overflow" => Some(Self::RouterChild),
            "security_triage" | "security" => Some(Self::SecurityTriage),
            "packaging_template" | "template" => Some(Self::PackagingTemplate),
            "formal_verifier" | "formal" => Some(Self::FormalVerifier),
            "worker_adapter" | "worker" => Some(Self::WorkerAdapter),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GateFast => "gate_fast",
            Self::PhysicsCheck => "physics_check",
            Self::RouterChild => "router_child",
            Self::SecurityTriage => "security_triage",
            Self::PackagingTemplate => "packaging_template",
            Self::FormalVerifier => "formal_verifier",
            Self::WorkerAdapter => "worker_adapter",
        }
    }
}

/// Static verified metadata for one PEFT/LoRA adapter specification.
#[derive(Debug, Clone, Serialize)]
pub struct AdapterSpec {
    pub id: &'static str,
    pub role: AdapterRole,
    pub base_model: &'static str,
    pub method: &'static str,
    pub rank: Option<u16>,
    pub alpha: Option<u16>,
    pub target_modules: &'static [&'static str],
    pub task: &'static str,
    pub availability: AdapterAvailability,
    pub local_weights_present: bool,
    pub use_as_reasoning_backbone: bool,
    pub next_action: &'static str,
}

/// Fail-closed 7-entry adapter metadata inventory.
pub struct AdapterRegistry;

impl AdapterRegistry {
    pub const ENTRIES: [AdapterSpec; 7] = [
        AdapterSpec {
            id: "gate_fast",
            role: AdapterRole::GateFast,
            base_model: "open-weight-reference-backbone",
            method: "peft-lora",
            rank: Some(8),
            alpha: Some(16),
            target_modules: &["q_proj", "v_proj"],
            task: "Fast eight-criterion structural gate classifier spec",
            availability: AdapterAvailability::UnTrainedLocalSpec,
            local_weights_present: false,
            use_as_reasoning_backbone: true,
            next_action: "NEEDS_CURATED_DATASET_AND_CONTROLLED_AB_EVAL",
        },
        AdapterSpec {
            id: "physics_check",
            role: AdapterRole::PhysicsCheck,
            base_model: "open-weight-reference-backbone",
            method: "peft-lora",
            rank: Some(16),
            alpha: Some(32),
            target_modules: &["q_proj", "v_proj", "o_proj"],
            task: "PDE CFL and divergence bound checker spec",
            availability: AdapterAvailability::UnTrainedLocalSpec,
            local_weights_present: false,
            use_as_reasoning_backbone: true,
            next_action: "NEEDS_CURATED_DATASET_AND_CONTROLLED_AB_EVAL",
        },
        AdapterSpec {
            id: "router_child",
            role: AdapterRole::RouterChild,
            base_model: "open-weight-reference-backbone",
            method: "peft-lora",
            rank: Some(8),
            alpha: Some(16),
            target_modules: &["q_proj", "v_proj"],
            task: "Hypercube Q_n bipartite parity overflow routing spec",
            availability: AdapterAvailability::UnTrainedLocalSpec,
            local_weights_present: false,
            use_as_reasoning_backbone: true,
            next_action: "NEEDS_CURATED_DATASET_AND_CONTROLLED_AB_EVAL",
        },
        AdapterSpec {
            id: "security_triage",
            role: AdapterRole::SecurityTriage,
            base_model: "Qwen/Qwen2.5-0.5B-Instruct",
            method: "peft-lora",
            rank: Some(32),
            alpha: Some(32),
            target_modules: &[],
            task: "Security triage SFT benchmark spec (no improvement claimed over base)",
            availability: AdapterAvailability::RemoteRegistryPrivate,
            local_weights_present: false,
            use_as_reasoning_backbone: true,
            next_action: "VERIFY_SHA256_AND_RUN_AB_BENCHMARK_BEFORE_SERVING",
        },
        AdapterSpec {
            id: "packaging_template",
            role: AdapterRole::PackagingTemplate,
            base_model: "Qwen/Qwen2.5-0.5B-Instruct",
            method: "peft-lora",
            rank: Some(16),
            alpha: None,
            target_modules: &[],
            task: "4-bit packaging template reference (not a reasoning backbone)",
            availability: AdapterAvailability::TemplateReferenceOnly,
            local_weights_present: false,
            use_as_reasoning_backbone: false,
            next_action: "REFERENCE_PACKAGING_ONLY",
        },
        AdapterSpec {
            id: "formal_verifier",
            role: AdapterRole::FormalVerifier,
            base_model: "Qwen/Qwen2.5",
            method: "peft-lora",
            rank: None,
            alpha: None,
            target_modules: &[],
            task: "Formal candidate spec (uninspected external artifact)",
            availability: AdapterAvailability::RemoteUninspected,
            local_weights_present: false,
            use_as_reasoning_backbone: false,
            next_action: "INSPECT_CONFIG_AND_DIGEST_BEFORE_LOADING",
        },
        AdapterSpec {
            id: "worker_adapter",
            role: AdapterRole::WorkerAdapter,
            base_model: "UNSPECIFIED_ARTIFACT_MISSING",
            method: "peft-lora",
            rank: None,
            alpha: None,
            target_modules: &[],
            task: "Worker serving adapter placeholder (artifact absent)",
            availability: AdapterAvailability::MissingArtifactBlob,
            local_weights_present: false,
            use_as_reasoning_backbone: false,
            next_action: "RECOVER_AND_VERIFY_ARTIFACT_DIGEST",
        },
    ];

    pub fn entries() -> &'static [AdapterSpec] {
        &Self::ENTRIES
    }

    pub fn find_by_role(role: AdapterRole) -> &'static AdapterSpec {
        Self::ENTRIES
            .iter()
            .find(|spec| spec.role == role)
            .expect("all AdapterRole variants are registered")
    }

    pub fn find_by_id_or_role(query: &str) -> Option<&'static AdapterSpec> {
        let q = query.trim().to_ascii_lowercase();
        if let Some(spec) = Self::ENTRIES.iter().find(|s| s.id == q) {
            return Some(spec);
        }
        AdapterRole::parse(&q).map(Self::find_by_role)
    }
}

/// Deterministic adapter selection bound to the credit guardrail and eight-criterion gate.
#[derive(Debug, Clone, Serialize)]
pub struct AdapterRouteSelection {
    pub adapter_id: &'static str,
    pub role: &'static str,
    pub base_model: &'static str,
    pub method: &'static str,
    pub rank: Option<u16>,
    pub alpha: Option<u16>,
    pub target_modules: &'static [&'static str],
    pub availability: AdapterAvailability,
    pub local_weights_present: bool,
    pub use_as_reasoning_backbone: bool,
    pub vetoed_by_gate: bool,
    pub execution_mode: &'static str,
    pub selection_reason: String,
    pub adapter_fingerprint: String,
    pub spend_cap_usd: f64,
    pub reserve_floor_usd: f64,
    pub next_action: &'static str,
}

fn build_selection(
    spec: &'static AdapterSpec,
    gate_passed: bool,
    reason: String,
) -> AdapterRouteSelection {
    let vetoed_by_gate = !gate_passed;
    let execution_mode = if vetoed_by_gate {
        "VETOED_NO_ADAPTER"
    } else {
        match spec.availability {
            AdapterAvailability::MissingArtifactBlob => "MISSING_BLOB_PULL_REQUIRED",
            AdapterAvailability::RemoteUninspected => "REMOTE_UNINSPECTED_INSPECT_FIRST",
            AdapterAvailability::TemplateReferenceOnly => "TEMPLATE_REFERENCE_ONLY",
            AdapterAvailability::UnTrainedLocalSpec
            | AdapterAvailability::RemoteRegistryPrivate => "SPEC_ONLY_METADATA_ATTACHED",
        }
    };

    let ledger = CreditLedger::default();
    let canonical = format!(
        "{}|{}|{}|{}",
        spec.id,
        spec.base_model,
        spec.availability.as_str(),
        execution_mode
    );

    AdapterRouteSelection {
        adapter_id: spec.id,
        role: spec.role.as_str(),
        base_model: spec.base_model,
        method: spec.method,
        rank: spec.rank,
        alpha: spec.alpha,
        target_modules: spec.target_modules,
        availability: spec.availability,
        local_weights_present: spec.local_weights_present,
        use_as_reasoning_backbone: spec.use_as_reasoning_backbone,
        vetoed_by_gate,
        execution_mode,
        selection_reason: reason,
        adapter_fingerprint: sha256_hex(canonical.as_bytes()),
        spend_cap_usd: ledger.hard_spend_cap_usd,
        reserve_floor_usd: ledger.reserved_floor_usd,
        next_action: spec.next_action,
    }
}

/// Deterministically selects adapter metadata for a domain/modality or explicit override.
pub fn select_adapter_for_task(
    domain: &str,
    modality: &str,
    role_override: Option<&str>,
    gate_passed: bool,
) -> Result<AdapterRouteSelection, String> {
    if let Some(raw_role) = role_override {
        let spec = AdapterRegistry::find_by_id_or_role(raw_role).ok_or_else(|| {
            format!(
                "Unknown adapter role/id '{raw_role}'. Valid: gate_fast, physics_check, router_child, security_triage, packaging_template, formal_verifier, worker_adapter"
            )
        })?;
        return Ok(build_selection(
            spec,
            gate_passed,
            format!("explicit_role:{raw_role}->{}", spec.id),
        ));
    }

    let dom = domain.trim().to_ascii_lowercase();
    let modality_norm = modality.trim().to_ascii_lowercase();
    let (spec, reason) = if matches!(dom.as_str(), "security" | "cybersec" | "audit" | "moa") {
        (
            AdapterRegistry::find_by_role(AdapterRole::SecurityTriage),
            format!("domain:{dom}->security_triage"),
        )
    } else if matches!(dom.as_str(), "physics" | "cfd" | "pde" | "taylor_green")
        || matches!(modality_norm.as_str(), "vision" | "creative")
    {
        (
            AdapterRegistry::find_by_role(AdapterRole::PhysicsCheck),
            format!("domain_or_modality:({dom},{modality_norm})->physics_check"),
        )
    } else if matches!(dom.as_str(), "overflow" | "router") || modality_norm == "overflow" {
        (
            AdapterRegistry::find_by_role(AdapterRole::RouterChild),
            format!("domain_or_modality:({dom},{modality_norm})->router_child"),
        )
    } else {
        (
            AdapterRegistry::find_by_role(AdapterRole::GateFast),
            format!("default_fast_gate:({dom},{modality_norm})->gate_fast"),
        )
    };

    Ok(build_selection(spec, gate_passed, reason))
}

/// Pairs an existing `CombinadicRoute` with the appropriate fail-closed adapter specification.
pub fn select_adapter_for_route(
    decision: &CombinadicRoute,
    domain: &str,
    gate_passed: bool,
) -> AdapterRouteSelection {
    let dom = domain.trim().to_ascii_lowercase();
    let (spec, reason) = if matches!(dom.as_str(), "security" | "cybersec" | "audit" | "moa") {
        (
            AdapterRegistry::find_by_role(AdapterRole::SecurityTriage),
            format!("route[{}]+domain:{dom}->security_triage", decision.workload_slug),
        )
    } else if matches!(dom.as_str(), "physics" | "cfd" | "pde" | "taylor_green")
        || decision.workload_slug.contains("compute")
    {
        (
            AdapterRegistry::find_by_role(AdapterRole::PhysicsCheck),
            format!("route[{}]->physics_check", decision.workload_slug),
        )
    } else if decision.bipartite_color == 1 || decision.workload_slug.contains("router") {
        (
            AdapterRegistry::find_by_role(AdapterRole::RouterChild),
            format!(
                "route[{}](color={})->router_child",
                decision.workload_slug, decision.bipartite_color
            ),
        )
    } else {
        (
            AdapterRegistry::find_by_role(AdapterRole::GateFast),
            format!(
                "route[{}](color={})->gate_fast",
                decision.workload_slug, decision.bipartite_color
            ),
        )
    };

    build_selection(spec, gate_passed, reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::combinadic::{find_workload, route_workload};

    #[test]
    fn registry_contains_all_7_honest_adapters_without_fake_weights() {
        assert_eq!(AdapterRegistry::entries().len(), 7);
        for spec in AdapterRegistry::entries() {
            assert!(
                !spec.local_weights_present,
                "spec {} must stay fail-closed",
                spec.id
            );
        }
        let template = AdapterRegistry::find_by_id_or_role("packaging_template").expect("exists");
        assert!(!template.use_as_reasoning_backbone);
        assert_eq!(
            template.availability,
            AdapterAvailability::TemplateReferenceOnly
        );

        let worker = AdapterRegistry::find_by_id_or_role("worker_adapter").expect("exists");
        assert_eq!(worker.availability, AdapterAvailability::MissingArtifactBlob);
    }

    #[test]
    fn selection_routes_roles_and_respects_gate_veto_and_budget() {
        let sec = select_adapter_for_task("security", "reasoning", None, true).expect("sec");
        assert_eq!(sec.adapter_id, "security_triage");
        assert_eq!(sec.execution_mode, "SPEC_ONLY_METADATA_ATTACHED");
        assert!((sec.spend_cap_usd - 100.0).abs() < 1e-9);
        assert!((sec.reserve_floor_usd - 50.0).abs() < 1e-9);

        let vetoed = select_adapter_for_task("physics", "vision", None, false).expect("vetoed");
        assert!(vetoed.vetoed_by_gate);
        assert_eq!(vetoed.execution_mode, "VETOED_NO_ADAPTER");

        let mut ledger = CreditLedger::default();
        let prod = find_workload("workload-01-router").expect("workload exists");
        let route = route_workload(prod, "adapter-test", false, 0.01, &mut ledger);
        let paired = select_adapter_for_route(&route, "general", true);
        assert_eq!(paired.adapter_id, "router_child");
        assert_eq!(paired.adapter_fingerprint.len(), 64);
    }
}
