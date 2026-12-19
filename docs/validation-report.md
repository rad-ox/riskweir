# Riskweir Slice 0 — Monte Carlo Statistical Validation Report

- **Status:** `PASS`
- **Rule:** `bernoulli_lr_v1` (fixed-alternative Bernoulli likelihood-ratio / linear betting supermartingale)
- **Runtime:** `19.912s` (pure Python 3.11+ stdlib, frozen seeds)
- **Scope note:** Finite-horizon Monte Carlo validates implementation correctness and operating characteristics; it does not replace Ville's inequality proof.

## 1. Type I Error Control Under $H_0$ (Aggressive Step-by-Step Optional Stopping)

| Scenario | $\theta_0$ | $q$ | $\alpha$ | True $p$ | Horizon $T$ | Reps $N$ | Crossed | Empirical Type I | 95% Clopper-Pearson CI | Pass |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| `T1_primary_boundary_null` | 0.05 | 0.01 | 0.05 | 0.05 | 500 | 20000 | 938 | **0.0469** | [0.0440, 0.0499] | PASS |
| `T2_primary_worse_null_008` | 0.05 | 0.01 | 0.05 | 0.08 | 500 | 10000 | 25 | **0.0025** | [0.0016, 0.0037] | PASS |
| `T3_primary_worse_null_015` | 0.05 | 0.01 | 0.05 | 0.15 | 500 | 10000 | 0 | **0.0000** | [0.0000, 0.0004] | PASS |
| `T4_strict_boundary_null_001` | 0.01 | 0.002 | 0.05 | 0.01 | 2000 | 10000 | 484 | **0.0484** | [0.0443, 0.0528] | PASS |
| `T5_tight_alpha_001` | 0.1 | 0.02 | 0.01 | 0.1 | 500 | 20000 | 190 | **0.0095** | [0.0082, 0.0109] | PASS |
| `T6_adaptive_conditional_null` | 0.05 | 0.01 | 0.05 | 0.05→0.1 | 500 | 10000 | 64 | **0.0064** | [0.0049, 0.0082] | PASS |

## 2. Multi-Rerun p-Hacking Stress Test Under $H_0$ ($p = \theta_0 = 0.05$, 20 reruns × 60 trials = 1200 IID trials, $N=10{,}000$)

*(Benchmark operating characteristics under the IID boundary-null model $p = \theta_0 = 0.05, q = 0.01, \alpha = 0.05$; these are not observed production failure rates. Single 60-trial binomial clean-run size: $0.95^{60} = 4.60698\% < 5\%$ nominal $\alpha$.)*

| Strategy | Exact Theory (1,200 IID) | Crossed / $N$ (MC) | Empirical Type I (MC) | 95% CI | Outcome vs $\alpha = 0.05$ |
|---|---:|---:|---:|---|---|
| **Riskweir append-only (`bernoulli_lr_v1`, no $\alpha$ reset)** | **4.93120%** | 447 / 10000 | **0.0447** | [0.0407, 0.0489] | Controlled ($\le 0.05$) |
| Naive $\alpha$-refinancing across 20 reruns (reset every 60 trials) | **61.06574%** | 5991 / 10000 | **0.5991** | [0.5894, 0.6087] | Inflated ($\gg 0.05$) |
| Naive continuous fixed-$n$ binomial peeking (every trial) | **24.25655%** | 2368 / 10000 | **0.2368** | [0.2285, 0.2453] | Inflated ($> 0.05$) |

## 3. Power & Stopping Time Under $H_1$ ($\theta_0 = 0.05, q = 0.01, \alpha = 0.05$)

| Scenario | True $p$ | Horizon $T$ | Reps $N$ | Crossed | Empirical Power | 95% CI | Mean Stop (All) | Mean / Median Crossing Step | Target | Pass |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---|
| `H1_zero_failures` | 0.0 | 500 | 2000 | 2000 | **1.0000** | [0.9982, 1.0000] | 73.0 | 73.0 / 73.0 | $\ge 1.00$ | PASS |
| `H1_half_q_0005` | 0.005 | 500 | 10000 | 10000 | **1.0000** | [0.9996, 1.0000] | 91.0 | 91.0 / 73.0 | $\ge 0.99$ | PASS |
| `H1_design_q_001` | 0.01 | 500 | 10000 | 9966 | **0.9966** | [0.9953, 0.9976] | 120.4 | 119.1 / 113.0 | $\ge 0.95$ | PASS |
| `H1_intermediate_002` | 0.02 | 500 | 10000 | 8126 | **0.8126** | [0.8048, 0.8202] | 240.2 | 180.2 / 153.0 | $\ge 0.65$ | PASS |
| `H1_close_to_null_003_T1500` | 0.03 | 1500 | 5000 | 2282 | **0.4564** | [0.4425, 0.4703] | 953.4 | 302.5 / 193.0 | $\ge 0.45$ | PASS |

## 4. Fail-Closed `incomparabile` Enforcement & Correlation Sensitivity

- **Unchecked latent block correlation demo** (marginal $p = 0.05$, block size `100`, $N=10000$): raw e-process without protocol checks falsely crosses at **`0.9500`** (95% CI [0.9455, 0.9542]). This proves why non-IID / unattested / duplicated streams MUST fail closed to `incomparabile`.

| Adversarial Case (80/80 successes) | Verdict | Statistics Withheld | Triggered Diagnostic(s) | Pass |
|---|---|---|---|---|
| `ADV01_correlated_replicates` | `incomparabile` | `true` | `protocol_assumption_violated` | PASS |
| `ADV02_unattested_protocol` | `incomparabile` | `true` | `protocol_assumption_violated` | PASS |
| `ADV03_unauthorized_attestor` | `incomparabile` | `true` | `unauthorized_or_missing_attestor` | PASS |
| `ADV04_duplicate_unit_replay` | `incomparabile` | `true` | `duplicate_unit_id` | PASS |
| `ADV05_reused_seed` | `incomparabile` | `true` | `duplicate_seed_violation` | PASS |
| `ADV06_duplicate_cluster` | `incomparabile` | `true` | `duplicate_cluster_id` | PASS |
| `ADV07_mixed_model_version` | `incomparabile` | `true` | `lineage_mismatch:model_digest` | PASS |
| `ADV08_mixed_prompt_version` | `incomparabile` | `true` | `lineage_mismatch:prompt_digest` | PASS |
| `ADV09_mixed_dataset_split` | `incomparabile` | `true` | `lineage_mismatch:dataset_digest` | PASS |
| `ADV10_tampered_hash_chain` | `incomparabile` | `true` | `entry_hash_tampered` | PASS |
| `ADV11_truncated_ledger_vs_checkpoint` | `incomparabile` | `true` | `checkpoint_truncated_ledger` | PASS |
| `ADV12_retroactive_invalidation` | `incomparabile` | `true` | `retroactive_invalidation` | PASS |
| `ADV13_excessive_unobservable` | `incomparabile` | `true` | `unobservable_count_exceeded` | PASS |
| `ADV14_duplicate_json_key` | `incomparabile` | `true` | `duplicate_json_key`, `hash_chain_broken` | PASS |

## 5. Fixed-Sample Binomial Reference Sanity Checks (Non-Sequential Only)

- `0/100` at $\alpha=0.05$: exact upper bound = `0.029513` (~2.95%)
- `0/298` at $\alpha=0.05$: exact upper bound = `0.010002` (>1.00%)
- `0/299` at $\alpha=0.05$: exact upper bound = `0.009969` (<1.00%)
