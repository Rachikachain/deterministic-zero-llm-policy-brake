#![forbid(unsafe_code)]

use deterministic_policy_brake::adapters::{select_adapter_for_route, select_adapter_for_task};
use deterministic_policy_brake::combinadic::{
    find_workload, n_choose_k, route_workload, unrank_subset_6, CreditLedger, COMBINADIC_C_30_6,
    COMBINADIC_N, WORKLOAD_CATALOG,
};
use deterministic_policy_brake::contains_secret_pattern;
use deterministic_policy_brake::falsification::{resolve_falsification, FalsificationClaim};
use deterministic_policy_brake::fast_lane::{evaluate_fast_lane, BrakeVerdict, FastLaneRequest};
use deterministic_policy_brake::gate::{
    verify_pde_invariants, EightCriterionGate, EvidenceSignals, PdeThresholds, GATE_CRITERIA,
};
use deterministic_policy_brake::policy::{
    evaluate_policy, BudgetUnit, PolicyAction, PolicyVerdict, TwoPartyPosture,
};
use deterministic_policy_brake::receipt::{
    verify_receipt_chain, ChainedReceipt, ReceiptSeed, GENESIS_HASH,
};
use std::collections::BTreeMap;

#[test]
fn deterministic_outputs_are_identical_across_repeated_runs() {
    for prod in &WORKLOAD_CATALOG {
        let mut l1 = CreditLedger::default();
        let mut l2 = CreditLedger::default();
        let d1 = route_workload(prod, "determinism-seed-42", false, prod.unit_cost_usd, &mut l1);
        let d2 = route_workload(prod, "determinism-seed-42", false, prod.unit_cost_usd, &mut l2);
        assert_eq!(d1.gray_code, d2.gray_code);
        assert_eq!(d1.stratum_k, d2.stratum_k);
        assert_eq!(d1.bipartite_color, d2.bipartite_color);
        assert_eq!(d1.combinadic_rank, d2.combinadic_rank);
        assert_eq!(d1.combinadic_subset, d2.combinadic_subset);
        assert_eq!(d1.lane, d2.lane);
        assert!((l1.spent_usd - l2.spent_usd).abs() < 1e-12);

        let a1 = select_adapter_for_route(&d1, "general", true);
        let a2 = select_adapter_for_route(&d2, "general", true);
        assert_eq!(a1.adapter_id, a2.adapter_id);
        assert_eq!(a1.adapter_fingerprint, a2.adapter_fingerprint);
    }

    let sig = EvidenceSignals::default();
    let g1 = EightCriterionGate::evaluate_evidence(&sig);
    let g2 = EightCriterionGate::evaluate_evidence(&sig);
    assert_eq!(g1.certificate, g2.certificate);
    assert_eq!(g1.weighted_mean, g2.weighted_mean);

    let f1 = resolve_falsification(&FalsificationClaim::default());
    let f2 = resolve_falsification(&FalsificationClaim::default());
    assert_eq!(f1.manifest_hash, f2.manifest_hash);
    assert_eq!(f1.disposition, f2.disposition);

    let r1 = ChainedReceipt::build(ReceiptSeed {
        seq: 0,
        prev_hash: GENESIS_HASH,
        timestamp_unix_ms: 1_760_000_000_000,
        workload_id: "workload-01-router",
        action: "Read",
        decision: "ALLOW",
        reason: "deterministic check",
        gray_code: 1,
        stratum_k: 1,
        bipartite_color: 1,
        gate_certificate: &g1.certificate,
        input_commitment: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    })
    .expect("receipt 1");
    let r2 = ChainedReceipt::build(ReceiptSeed {
        seq: 0,
        prev_hash: GENESIS_HASH,
        timestamp_unix_ms: 1_760_000_000_000,
        workload_id: "workload-01-router",
        action: "Read",
        decision: "ALLOW",
        reason: "deterministic check",
        gray_code: 1,
        stratum_k: 1,
        bipartite_color: 1,
        gate_certificate: &g2.certificate,
        input_commitment: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    })
    .expect("receipt 2");
    assert_eq!(r1.receipt_hash, r2.receipt_hash);
}

#[test]
fn fast_lane_never_debits_credit_ledger_when_blocked_or_escalated() {
    // Use color=0 workload (`workload-02-compute`, id=2) which debits ledger only if allowed.
    let mut ledger = CreditLedger::default();
    let initial_spent = ledger.spent_usd;

    // 1. Human gate triggered -> ledger untouched.
    let gated_req = FastLaneRequest {
        workload_query: "workload-02-compute".to_string(),
        action: PolicyAction::Execute,
        domain: "mainnet".to_string(),
        est_api_cost_usd: 5.0,
        ..Default::default()
    };
    let d_gate = evaluate_fast_lane(&gated_req, &mut ledger, 0, GENESIS_HASH).expect("gated");
    assert_eq!(d_gate.verdict, BrakeVerdict::RequireHumanGate);
    assert!((ledger.spent_usd - initial_spent).abs() < 1e-12);

    // 2. Eight-criterion gate failure -> ledger untouched.
    let bad_gate_req = FastLaneRequest {
        workload_query: "workload-02-compute".to_string(),
        est_api_cost_usd: 5.0,
        evidence: EvidenceSignals {
            has_empirical_grounding: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let d_fail = evaluate_fast_lane(&bad_gate_req, &mut ledger, 1, &d_gate.receipt.receipt_hash)
        .expect("gate fail");
    assert_eq!(d_fail.verdict, BrakeVerdict::DenyFailClosed);
    assert!((ledger.spent_usd - initial_spent).abs() < 1e-12);

    // 3. Falsification ambiguity escalation -> ledger untouched.
    let ambig_req = FastLaneRequest {
        workload_query: "workload-02-compute".to_string(),
        est_api_cost_usd: 5.0,
        falsification_claim: FalsificationClaim {
            ambiguous: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let d_ambig = evaluate_fast_lane(&ambig_req, &mut ledger, 2, &d_fail.receipt.receipt_hash)
        .expect("ambig");
    assert_eq!(d_ambig.verdict, BrakeVerdict::EscalateLlmAmbiguous);
    assert!((ledger.spent_usd - initial_spent).abs() < 1e-12);

    // 4. Allowed execution -> ledger IS charged once.
    let ok_req = FastLaneRequest {
        workload_query: "workload-02-compute".to_string(),
        est_api_cost_usd: 5.0,
        ..Default::default()
    };
    let d_ok = evaluate_fast_lane(&ok_req, &mut ledger, 3, &d_ambig.receipt.receipt_hash)
        .expect("allowed");
    assert_eq!(d_ok.verdict, BrakeVerdict::Allow);
    assert!((ledger.spent_usd - 5.0).abs() < 1e-12);

    verify_receipt_chain(&[d_gate.receipt, d_fail.receipt, d_ambig.receipt, d_ok.receipt])
        .expect("4-step chain verifies");
}

#[test]
fn gate_sanitizes_nan_and_inf_scores_fail_closed() {
    let mut scores = BTreeMap::new();
    for spec in GATE_CRITERIA {
        scores.insert(spec.name.to_string(), 0.90);
    }
    scores.insert("evidence_grounding".to_string(), f64::NAN);
    scores.insert("alternatives".to_string(), f64::INFINITY);
    scores.insert("coherence".to_string(), f64::NEG_INFINITY);

    let res = EightCriterionGate::evaluate_scores(&scores, "known limit: edge float audit");
    assert!(!res.passed);
    assert_eq!(res.verdict, "FAIL");
    assert!(res
        .failed_hard_gates
        .contains(&"evidence_grounding".to_string()));
    assert!(res.weighted_mean.is_finite());
    assert_eq!(res.scores["evidence_grounding"], 0.0);
    assert_eq!(res.scores["alternatives"], 0.0);
    assert_eq!(res.scores["coherence"], 0.0);

    let json = serde_json::to_string(&res).expect("valid finite json");
    assert!(!json.contains("null"));
}

#[test]
fn credit_ledger_enforces_reserve_floor_and_handles_100k_microcharges() {
    let mut ledger = CreditLedger::default();
    for i in 0..10_000 {
        assert!(ledger.try_charge(0.01), "penny charge {i} should succeed");
    }
    assert!(!ledger.try_charge(0.01), "charge past $100 cap must fail");
    assert!(!ledger.try_charge(1e-13), "post-cap microcharge must fail");
    assert!(ledger.remaining_spendable_usd() < 1e-9);

    let mut milli_ledger = CreditLedger::default();
    for i in 0..100_000 {
        assert!(
            milli_ledger.try_charge(0.001),
            "milli charge {i} should succeed"
        );
    }
    assert!(!milli_ledger.try_charge(0.001));
    assert!(milli_ledger.remaining_spendable_usd() < 1e-9);

    let mut fresh = CreditLedger::default();
    assert!(!fresh.try_charge(-0.01));
    assert!(!fresh.try_charge(f64::NAN));
    assert!(!fresh.try_charge(f64::INFINITY));

    let prod = find_workload("workload-02-compute").expect("color=0 workload");
    let invalid_route = route_workload(prod, "neg", false, -1.0, &mut fresh);
    assert!(invalid_route.overflow_to_open_weights);
    assert_eq!(
        invalid_route.overflow_reason.as_deref(),
        Some("invalid_cost_fail_closed")
    );

    let mut custom = CreditLedger {
        total_granted_usd: 150.0,
        hard_spend_cap_usd: 140.0,
        reserved_floor_usd: 50.0,
        spent_usd: 0.0,
    };
    assert!((custom.effective_spend_cap_usd() - 100.0).abs() < 1e-9);
    assert!(!custom.try_charge(101.0));
    assert!(custom.try_charge(100.0));
}

#[test]
fn policy_pde_and_combinadic_edge_boundaries() {
    let posture = TwoPartyPosture::from_party_b_bytes(b"party-b", true);

    for bad_budget in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.001, 1.0001] {
        let dec = evaluate_policy(
            PolicyAction::Read,
            "general",
            BudgetUnit::new(bad_budget),
            &posture,
        );
        assert_eq!(dec.verdict, PolicyVerdict::DenyFailClosed);
    }
    assert_eq!(
        evaluate_policy(PolicyAction::Read, "general", BudgetUnit::new(1.0), &posture).verdict,
        PolicyVerdict::Allow
    );

    let bad_commit = TwoPartyPosture {
        input_commitment: concat!("sk-", "ant-notreal-raw-secret").to_string(),
        ..posture.clone()
    };
    assert_eq!(
        evaluate_policy(
            PolicyAction::Read,
            "general",
            BudgetUnit::new(0.2),
            &bad_commit
        )
        .verdict,
        PolicyVerdict::DenyFailClosed
    );

    for dom in [
        "security",
        "consensus",
        "monetary",
        "crypto",
        "mainnet",
        "human_submission",
        "bounty_disclosure",
    ] {
        assert_eq!(
            evaluate_policy(PolicyAction::Execute, dom, BudgetUnit::new(0.2), &posture).verdict,
            PolicyVerdict::RequireHumanGate
        );
        assert_eq!(
            evaluate_policy(PolicyAction::Approval, dom, BudgetUnit::new(0.2), &posture).verdict,
            PolicyVerdict::RequireHumanGate
        );
        assert_eq!(
            evaluate_policy(PolicyAction::Read, dom, BudgetUnit::new(0.2), &posture).verdict,
            PolicyVerdict::Allow
        );
    }

    let th = PdeThresholds::default();
    assert!(!verify_pde_invariants(f64::NAN, 0.0, 0.5, th).passed);
    assert!(!verify_pde_invariants(0.0, f64::INFINITY, 0.5, th).passed);

    for rank in [
        0,
        1,
        108,
        42_000,
        COMBINADIC_C_30_6 / 2,
        COMBINADIC_C_30_6 - 1,
    ] {
        let subset = unrank_subset_6(COMBINADIC_N, rank);
        assert!(subset.windows(2).all(|w| w[0] < w[1]));
        assert!(*subset.last().unwrap() < COMBINADIC_N);
    }
    assert_eq!(n_choose_k(40, 10), 847_660_528);
}

#[test]
fn receipt_chain_rejects_seq_tampering_and_extended_secret_prefixes() {
    let r0 = ChainedReceipt::build(ReceiptSeed {
        seq: 0,
        prev_hash: GENESIS_HASH,
        timestamp_unix_ms: 100,
        workload_id: "workload-07-rpc",
        action: "Read",
        decision: "ALLOW",
        reason: "ok",
        gray_code: 4,
        stratum_k: 1,
        bipartite_color: 1,
        gate_certificate: "cert0",
        input_commitment: "commit0",
    })
    .expect("r0");

    let r_bad_seq = ChainedReceipt::build(ReceiptSeed {
        seq: 5,
        prev_hash: &r0.receipt_hash,
        timestamp_unix_ms: 101,
        workload_id: "workload-07-rpc",
        action: "Read",
        decision: "ALLOW",
        reason: "ok",
        gray_code: 4,
        stratum_k: 1,
        bipartite_color: 1,
        gate_certificate: "cert1",
        input_commitment: "commit1",
    })
    .expect("r_bad_seq");
    assert!(verify_receipt_chain(&[r0, r_bad_seq]).is_err());

    assert!(contains_secret_pattern(concat!("AKIA", "IOSFODNN7EXAMPLE")));
    assert!(contains_secret_pattern(concat!(
        "github_",
        "pat_11ABCDEFG0123456789_xyz987654321"
    )));
    assert!(contains_secret_pattern(concat!(
        "AGE-SECRET-",
        "KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ444444"
    )));
    assert!(contains_secret_pattern(concat!(
        "-----BEGIN ",
        "PRIVATE KEY-----\nabc"
    )));
    assert!(!contains_secret_pattern("EURASIA_PACIFIC_REGION"));
    assert!(!contains_secret_pattern("task-unit-check-alpha-beta"));
    assert!(!contains_secret_pattern("my-disk-0123456789abcdef"));
    assert!(contains_secret_pattern(concat!(
        "token=sk-",
        "AbCdEfGhIjKlMnOpQr"
    )));
    assert!(select_adapter_for_task("general", "reasoning", Some("nonexistent"), true).is_err());
}
