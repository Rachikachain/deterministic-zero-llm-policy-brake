# Deterministic Zero-LLM Policy Brake & Multi-Adapter Scheduler

A `#![forbid(unsafe_code)]` Rust core and companion Python curriculum builder implementing a sub-millisecond deterministic fast-lane policy brake, binary reflected Gray-code + exact combinadic $\binom{30}{6}$ routing, eight-criterion falsifiability gating, fail-closed adapter specification registry, two-party payload commitment isolation, and SHA-256 hash-chained audit receipts.

## Components

### Rust Core (`deterministic_policy_brake`)
1. **Combinadic & Hypercube Routing (`combinadic`)**
   - Binary reflected Gray code $g(i) = i \oplus (i \gg 1)$, Hamming stratum $k(i) = W_H(g(i))$, and bipartite parity $c(i) = k(i) \bmod 2$ ($\chi(Q_n) = 2$).
   - Exact compile-time Pascal lookup table for $\binom{30}{6} = 593{,}775$ and deterministic lexicographic 6-subset unranking (`unrank_subset_6`), emitting a `CombinadicRoute`.
   - Monotone `CreditLedger` enforcing both a hard active spend ceiling (`$100.00`) and untouched reserve floor (`$50.00`) with decimal-grid ULP snapping tested across 100,000 micro-charges.
2. **Eight-Criterion Structural Gate (`gate`)**
   - `EightCriterionGate` evaluates 8 weighted criteria with hard-gate fail-closed checks on `evidence_grounding` and `falsifiability`, NaN/Inf sanitization, explicit epistemic-limit markers, deterministic SHA-256 certificates, and 2D PDE invariant tolerance verification (`verify_pde_invariants`).
3. **Zero-LLM Falsification State Machine (`falsification`)**
   - `FalsificationDisposition` (`FastPass`, `FastBrakeDeny`, `EscalateToLlm`) enforces zero stochastic model calls on the fast path unless explicit ambiguity is declared, anchored by a SHA-256 commitment digest.
4. **Budget-Unit Policy Brake & Two-Party Isolation (`policy`)**
   - `BudgetUnit` ceiling (`1.0` unit per task), sensitive-domain human-gate triggers (`security`, `consensus`, `monetary`, `crypto`, `mainnet`, `human_submission`, `bounty_disclosure`), SHA-256 Party-B payload commitment without raw plaintext exposure (`TwoPartyPosture`), and fail-closed 7-layer stack diagnostics (`ZeroGapReport`).
5. **Chained SHA-256 Audit Receipts (`receipt`)**
   - `ChainedReceipt` links sequential `seq` and `prev_hash` from `GENESIS_HASH`, rejecting secret-like token prefixes before persistence and verifying full chain integrity.
6. **Fail-Closed Adapter Specification Registry (`adapters`)**
   - `AdapterRegistry` attaches deterministic adapter metadata (`AdapterRouteSelection`) without fabricating local weights (`local_weights_present: false`) and immediately overrides execution mode to `VETOED_NO_ADAPTER` whenever the eight-criterion gate vetoes a request.
7. **Unified Zero-LLM Fast Lane (`fast_lane`)**
   - Composes policy, falsification, eight-criterion gate, combinadic routing, and chained receipt emission while guaranteeing the caller's `CreditLedger` is never debited on denied, human-gated, or escalated outcomes.

### Python Stratified Curriculum Builder (`curriculum/stratified_curriculum.py`)
- Pure-stdlib deterministic JSONL normalizer, SHA-256 deduplicator, script/language classifier, short-to-long complexity phaser, and round-robin `(source, language)` stratum interleaver emitting `train.jsonl`, `val.jsonl`, and a SHA-256 `manifest.json`.

## Verification Boundaries

See [CLAIMS.md](CLAIMS.md) for strict empirical boundaries. In particular, this repository makes **no claim** that fine-tuned LoRA adapters outperform base models; adapter metadata is strictly fail-closed and observational.

## Quickstart & Verification

```bash
cargo test
cargo clippy --all-targets -- -D warnings
pytest -v
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
