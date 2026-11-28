//! Combinadic routing (binary reflected Gray-code Q_n + C(30, 6)) and reserve-preserving CreditLedger.

use crate::sha256_bytes;
use serde::{Deserialize, Serialize};

pub const COMBINADIC_N: usize = 30;
pub const COMBINADIC_K: usize = 6;
pub const COMBINADIC_C_30_6: u64 = 593_775;

/// Active inference lane chosen deterministically by bipartite parity and CreditLedger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteLane {
    HostedReasoningApi,
    OpenWeightOverflow,
}

impl RouteLane {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostedReasoningApi => "Hosted_Reasoning_API",
            Self::OpenWeightOverflow => "Open_Weight_Overflow",
        }
    }
}

/// Workload descriptor mapped onto hypercube Q_n coordinates and combinadic subsets.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct WorkloadSpec {
    pub id: u32,
    pub slug: &'static str,
    pub unit_cost_usd: f64,
    pub micro_units: u64,
    pub gate_required: bool,
}

/// Reference 11-workload catalog for deterministic routing verification.
pub const WORKLOAD_CATALOG: [WorkloadSpec; 11] = [
    WorkloadSpec {
        id: 0,
        slug: "workload-00-monitor",
        unit_cost_usd: 0.01,
        micro_units: 10_000,
        gate_required: false,
    },
    WorkloadSpec {
        id: 1,
        slug: "workload-01-router",
        unit_cost_usd: 0.02,
        micro_units: 20_000,
        gate_required: true,
    },
    WorkloadSpec {
        id: 2,
        slug: "workload-02-compute",
        unit_cost_usd: 0.05,
        micro_units: 50_000,
        gate_required: true,
    },
    WorkloadSpec {
        id: 3,
        slug: "workload-03-attest",
        unit_cost_usd: 0.005,
        micro_units: 5_000,
        gate_required: false,
    },
    WorkloadSpec {
        id: 4,
        slug: "workload-04-sandbox",
        unit_cost_usd: 0.015,
        micro_units: 15_000,
        gate_required: true,
    },
    WorkloadSpec {
        id: 5,
        slug: "workload-05-queue",
        unit_cost_usd: 0.01,
        micro_units: 10_000,
        gate_required: true,
    },
    WorkloadSpec {
        id: 6,
        slug: "workload-06-policy",
        unit_cost_usd: 0.005,
        micro_units: 5_000,
        gate_required: true,
    },
    WorkloadSpec {
        id: 7,
        slug: "workload-07-rpc",
        unit_cost_usd: 0.001,
        micro_units: 1_000,
        gate_required: false,
    },
    WorkloadSpec {
        id: 8,
        slug: "workload-08-meter",
        unit_cost_usd: 0.025,
        micro_units: 25_000,
        gate_required: false,
    },
    WorkloadSpec {
        id: 9,
        slug: "workload-09-bridge",
        unit_cost_usd: 0.01,
        micro_units: 10_000,
        gate_required: false,
    },
    WorkloadSpec {
        id: 10,
        slug: "workload-10-egress",
        unit_cost_usd: 0.01,
        micro_units: 10_000,
        gate_required: false,
    },
];

/// Hard-capped credit ledger ($150 total granted, $100 hard spend cap, $50 reserved floor).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CreditLedger {
    pub total_granted_usd: f64,
    pub hard_spend_cap_usd: f64,
    pub reserved_floor_usd: f64,
    pub spent_usd: f64,
}

impl Default for CreditLedger {
    fn default() -> Self {
        Self {
            total_granted_usd: 150.0,
            hard_spend_cap_usd: 100.0,
            reserved_floor_usd: 50.0,
            spent_usd: 0.0,
        }
    }
}

impl CreditLedger {
    /// Returns the effective active spend ceiling respecting both `hard_spend_cap_usd` and `reserved_floor_usd`.
    pub fn effective_spend_cap_usd(&self) -> f64 {
        if !self.total_granted_usd.is_finite()
            || !self.hard_spend_cap_usd.is_finite()
            || !self.reserved_floor_usd.is_finite()
            || self.total_granted_usd < 0.0
            || self.hard_spend_cap_usd < 0.0
            || self.reserved_floor_usd < 0.0
        {
            return 0.0;
        }
        let floor_cap = (self.total_granted_usd - self.reserved_floor_usd).max(0.0);
        self.hard_spend_cap_usd.min(floor_cap)
    }

    /// Returns remaining spendable balance below the effective spend cap.
    pub fn remaining_spendable_usd(&self) -> f64 {
        if !self.spent_usd.is_finite() || self.spent_usd < 0.0 {
            return 0.0;
        }
        (self.effective_spend_cap_usd() - self.spent_usd).max(0.0)
    }

    /// Returns `true` if charging `est_cost_usd` stays within the hard cap and reserve floor.
    pub fn can_charge_paid_api(&self, est_cost_usd: f64) -> bool {
        if !est_cost_usd.is_finite()
            || est_cost_usd < 0.0
            || !self.spent_usd.is_finite()
            || self.spent_usd < 0.0
        {
            return false;
        }
        let cap = self.effective_spend_cap_usd();
        if est_cost_usd == 0.0 {
            return self.spent_usd <= cap;
        }
        self.spent_usd < cap && (self.spent_usd + est_cost_usd) <= cap + 1e-12
    }

    /// Records a charge if under cap; returns `false` if overflow to open weights is required.
    pub fn try_charge(&mut self, est_cost_usd: f64) -> bool {
        if !self.can_charge_paid_api(est_cost_usd) {
            return false;
        }
        let cap = self.effective_spend_cap_usd();
        let next = snap_decimal_usd(self.spent_usd + est_cost_usd, self.spent_usd, est_cost_usd);
        self.spent_usd = next.min(cap);
        true
    }
}

/// Snaps near-exact decimal USD sums back to the decimal grid to prevent IEEE-754 ULP drift
/// over thousands of micro-charges while leaving non-grid charges untouched.
fn snap_decimal_usd(raw: f64, spent: f64, est_cost_usd: f64) -> f64 {
    let scale = if raw <= 1_000.0 {
        1e10
    } else if raw <= 1_000_000.0 {
        1e7
    } else {
        return raw;
    };
    let snapped = (raw * scale).round() / scale;
    let tol = 8.0 * f64::EPSILON * raw.max(1.0);
    if (raw - snapped).abs() <= tol && (est_cost_usd == 0.0 || snapped > spent) {
        snapped
    } else {
        raw
    }
}

/// Complete deterministic combinadic and bipartite hypercube routing decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CombinadicRoute {
    pub workload_id: u32,
    pub workload_slug: String,
    pub unit_cost_usd: f64,
    pub micro_units: u64,
    pub gate_required: bool,
    pub gray_code: u32,
    pub stratum_k: u32,
    pub bipartite_color: u8,
    pub combinadic_rank: u64,
    pub combinadic_subset: [usize; COMBINADIC_K],
    pub lane: String,
    pub overflow_to_open_weights: bool,
    pub overflow_reason: Option<String>,
}

/// Computes binary reflected Gray code `id ^ (id >> 1)`.
pub fn gray_code(id: u32) -> u32 {
    id ^ (id >> 1)
}

/// Computes hypercube Hamming stratum `popcount(gray_code(id))`.
pub fn stratum_k(id: u32) -> u32 {
    gray_code(id).count_ones()
}

/// Computes bipartite hypercube parity (`stratum_k(id) & 1`).
pub fn bipartite_color(id: u32) -> u8 {
    (stratum_k(id) & 1) as u8
}

const fn build_pascal_31_6() -> [[u64; COMBINADIC_K + 1]; COMBINADIC_N + 1] {
    let mut table = [[0u64; COMBINADIC_K + 1]; COMBINADIC_N + 1];
    let mut n = 0usize;
    while n <= COMBINADIC_N {
        table[n][0] = 1;
        let mut k = 1usize;
        while k <= COMBINADIC_K && k <= n {
            table[n][k] = if k == n {
                1
            } else {
                table[n - 1][k - 1] + table[n - 1][k]
            };
            k += 1;
        }
        n += 1;
    }
    table
}

const PASCAL_31_6: [[u64; COMBINADIC_K + 1]; COMBINADIC_N + 1] = build_pascal_31_6();

/// Exact binomial coefficient `C(n, k)` via O(1) compile-time table and multiplicative fallback.
pub fn n_choose_k(n: usize, k: usize) -> u64 {
    if k > n {
        return 0;
    }
    if n <= COMBINADIC_N && k <= COMBINADIC_K {
        return PASCAL_31_6[n][k];
    }
    let k = k.min(n - k);
    let mut acc: u128 = 1;
    for i in 0..k {
        acc = acc
            .checked_mul((n - i) as u128)
            .map_or(u128::MAX, |v| v / (i + 1) as u128);
    }
    u64::try_from(acc).unwrap_or(u64::MAX)
}

/// Unranks `rank` in `0..C(n, 6)` into the unique lexicographic 6-subset of `0..n`.
pub fn unrank_subset_6(n: usize, mut rank: u64) -> [usize; COMBINADIC_K] {
    assert!(n >= COMBINADIC_K, "n must be >= {COMBINADIC_K}");
    let total = n_choose_k(n, COMBINADIC_K);
    rank %= total;

    let mut out = [0usize; COMBINADIC_K];
    let mut next_candidate = 0usize;
    for (slot_idx, slot) in out.iter_mut().enumerate() {
        let rem = COMBINADIC_K - slot_idx;
        let mut candidate = next_candidate;
        while candidate < n {
            let count = n_choose_k(n - 1 - candidate, rem - 1);
            if rank < count {
                *slot = candidate;
                next_candidate = candidate + 1;
                break;
            }
            rank -= count;
            candidate += 1;
        }
    }
    out
}

/// Looks up one of the 11 reference workloads by numeric ID (`"0"`..`"10"`) or slug.
pub fn find_workload(query: &str) -> Option<&'static WorkloadSpec> {
    if let Ok(id) = query.parse::<u32>() {
        return WORKLOAD_CATALOG.iter().find(|w| w.id == id);
    }
    WORKLOAD_CATALOG.iter().find(|w| w.slug == query)
}

/// Computes deterministic combinadic routing and CreditLedger lane selection for `workload`.
pub fn route_workload(
    workload: &WorkloadSpec,
    seed: &str,
    bulk_overflow: bool,
    est_api_cost_usd: f64,
    ledger: &mut CreditLedger,
) -> CombinadicRoute {
    let gray = gray_code(workload.id);
    let stratum = stratum_k(workload.id);
    let color = bipartite_color(workload.id);

    let full_seed = format!("{seed}:{}:{}:{}", workload.id, workload.slug, gray);
    let digest = sha256_bytes(full_seed.as_bytes());
    let raw_u64 = u64::from_be_bytes(digest[..8].try_into().expect("8-byte slice"));
    let combinadic_rank = raw_u64 % COMBINADIC_C_30_6;
    let combinadic_subset = unrank_subset_6(COMBINADIC_N, combinadic_rank);

    let mut overflow_reason = None;
    let lane = if color == 1 {
        overflow_reason = Some("bipartite_color_1".to_string());
        RouteLane::OpenWeightOverflow
    } else if bulk_overflow {
        overflow_reason = Some("bulk_overflow_policy".to_string());
        RouteLane::OpenWeightOverflow
    } else if !est_api_cost_usd.is_finite() || est_cost_invalid(est_api_cost_usd) {
        overflow_reason = Some("invalid_cost_fail_closed".to_string());
        RouteLane::OpenWeightOverflow
    } else if !ledger.try_charge(est_api_cost_usd) {
        overflow_reason = Some("credit_hard_cap_100_reached".to_string());
        RouteLane::OpenWeightOverflow
    } else {
        RouteLane::HostedReasoningApi
    };

    CombinadicRoute {
        workload_id: workload.id,
        workload_slug: workload.slug.to_string(),
        unit_cost_usd: workload.unit_cost_usd,
        micro_units: workload.micro_units,
        gate_required: workload.gate_required,
        gray_code: gray,
        stratum_k: stratum,
        bipartite_color: color,
        combinadic_rank,
        combinadic_subset,
        lane: lane.as_str().to_string(),
        overflow_to_open_weights: overflow_reason.is_some(),
        overflow_reason,
    }
}

fn est_cost_invalid(cost: f64) -> bool {
    cost < 0.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combinadic_c30_6_and_unranking_bounds() {
        assert_eq!(n_choose_k(COMBINADIC_N, COMBINADIC_K), COMBINADIC_C_30_6);
        assert_eq!(unrank_subset_6(COMBINADIC_N, 0), [0, 1, 2, 3, 4, 5]);
        assert_eq!(
            unrank_subset_6(COMBINADIC_N, COMBINADIC_C_30_6 - 1),
            [24, 25, 26, 27, 28, 29]
        );
    }

    #[test]
    fn all_11_workloads_match_gray_code_stratum_and_color() {
        let expected: [(u32, u32, u32, u8); 11] = [
            (0, 0, 0, 0),
            (1, 1, 1, 1),
            (2, 3, 2, 0),
            (3, 2, 1, 1),
            (4, 6, 2, 0),
            (5, 7, 3, 1),
            (6, 5, 2, 0),
            (7, 4, 1, 1),
            (8, 12, 2, 0),
            (9, 13, 3, 1),
            (10, 15, 4, 0),
        ];
        for (id, gray, stratum, color) in expected {
            assert_eq!(gray_code(id), gray, "id={id}");
            assert_eq!(stratum_k(id), stratum, "id={id}");
            assert_eq!(bipartite_color(id), color, "id={id}");
        }
    }

    #[test]
    fn credit_ledger_preserves_50_usd_reserve_floor() {
        let mut ledger = CreditLedger::default();
        assert!((ledger.remaining_spendable_usd() - 100.0).abs() < 1e-9);
        assert!(ledger.try_charge(100.0));
        assert!((ledger.remaining_spendable_usd() - 0.0).abs() < 1e-9);

        let compute = find_workload("workload-02-compute").expect("workload exists");
        let decision = route_workload(compute, "cap-test", false, 0.01, &mut ledger);
        assert!(decision.overflow_to_open_weights);
        assert_eq!(decision.lane, "Open_Weight_Overflow");
        assert_eq!(
            decision.overflow_reason.as_deref(),
            Some("credit_hard_cap_100_reached")
        );
    }
}
