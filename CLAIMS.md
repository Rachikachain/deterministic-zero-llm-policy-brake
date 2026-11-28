# Verification Boundaries & Honesty Rules

A claim without an executed, reproducible test in this repository is **UNVERIFIED**.

## Verified Offline in This Repository

| Property | Verification Command | Scope |
|---|---|---|
| Exact combinadic $\binom{30}{6} = 593{,}775$, Gray-code parity, and lexicographic unranking | `cargo test combinadic` | Pure Rust unit + integration tests |
| CreditLedger reserve floor preservation across 100,000 micro-charges | `cargo test credit_ledger` | Pure Rust unit + integration tests |
| Eight-criterion gate NaN/Inf fail-closed handling and SHA-256 certificate stability | `cargo test gate` | Pure Rust unit + integration tests |
| Fast-lane zero-LLM path never debits ledger on deny, human gate, or escalation | `cargo test fast_lane` | Pure Rust unit + integration tests |
| Chained SHA-256 receipts reject tampering, non-contiguous sequences, and secret prefixes | `cargo test receipt` | Pure Rust unit + integration tests |
| Fail-closed adapter registry never fabricates local weights and honors gate vetoes | `cargo test adapters` | Pure Rust unit + integration tests |
| Deterministic stratified curriculum builder produces byte-identical manifests | `pytest -v` | Pure Python stdlib suite |

## Explicitly NOT Claimed (Unverified / Out of Scope)

1. **LoRA adapter quality:** This repository does **not** claim that any LoRA adapter improves accuracy or task quality over its base model. Controlled A/B benchmarks on small-scale probes have observed regressions on non-English prompts; adapter entries in `AdapterRegistry` are specification metadata only (`local_weights_present: false`).
2. **Free-text LLM determinism:** Deterministic policy braking applies to structured inputs and commitments; unconstrained free-text LLM decoding is non-deterministic unless paired with grammar-constrained decoding and external runtime checks.
3. **Bit-exact GPU inference:** GPU kernels are not claimed to be bit-exact across hardware architectures without independent cross-device replay evidence.
4. **On-chain finality or external attestation:** Receipts in this crate prove sequential local hash-chain integrity; external timestamping or on-chain anchoring is out of scope.

## Honesty Principles

1. Passing unit tests prove the tested invariant, not downstream model quality.
2. Content-addressed digests prove integrity and determinism, not weight superiority.
3. "Reproducible", "attested", and "auditable" are distinct properties and are never conflated.
