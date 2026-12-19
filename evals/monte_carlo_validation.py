#!/usr/bin/env python3
"""Riskweir Slice 0 — Pre-registered Monte Carlo statistical validation suite.

Verifies empirically (with frozen seeds, horizons, and tolerances):
  A. Type I error control (<= alpha) under H0 (boundary p = theta_0, worse nulls p > theta_0,
     and adaptive conditional-null adversary) with aggressive step-by-step optional stopping.
  B. Multi-rerun p-hacking comparison: Riskweir single-family append-only e-process vs
     naive alpha-refinancing across 20 reruns and naive continuous fixed-n binomial peeking.
  C. Power and stopping time distribution under H1 (p = 0, q/2, q, intermediate < theta_0).
  D. Fail-closed `incomparabile` enforcement via `riskweir.evaluate_ledger` on 14 adversarial
     integrity/lineage/correlation/protocol scenarios, plus an explicit latent-correlation
     sensitivity check illustrating why unattested correlation must fail closed.

Note: Finite-horizon Monte Carlo simulations validate implementation correctness and operating
characteristics; they do not replace Ville's anytime-valid inequality proof.
"""

from __future__ import annotations

import argparse
from decimal import Decimal, localcontext
import json
import math
from pathlib import Path
import random
import statistics
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from eprocess import (  # noqa: E402
    EProcessSpec,
    GENESIS_PREV_HASH,
    canonical_digest,
    canonical_json_bytes,
    clopper_pearson_two_sided_ci,
    compute_entry_hash,
    fixed_sample_binomial_upper_bound,
)
from riskweir import evaluate_ledger, validate_policy_dict  # noqa: E402

# Frozen pre-registered validation configuration (Slice 0).
PREREGISTERED_CONFIG: dict[str, Any] = {
    "version": "riskweir.mc-validation/1",
    "master_seed": 20261211,
    "ci_confidence": 0.95,
    "type1_ci_slack_policy": (
        "Pass requires observed_rate <= alpha OR lower_95_ci <= alpha "
        "(strictly checking no credible violation of Ville bound)."
    ),
    "type1_scenarios": [
        {
            "id": "T1_primary_boundary_null",
            "theta0": 0.05,
            "q": 0.01,
            "alpha": 0.05,
            "true_p": 0.05,
            "horizon": 500,
            "replications": 20000,
            "seed": 1001,
        },
        {
            "id": "T2_primary_worse_null_008",
            "theta0": 0.05,
            "q": 0.01,
            "alpha": 0.05,
            "true_p": 0.08,
            "horizon": 500,
            "replications": 10000,
            "seed": 1002,
        },
        {
            "id": "T3_primary_worse_null_015",
            "theta0": 0.05,
            "q": 0.01,
            "alpha": 0.05,
            "true_p": 0.15,
            "horizon": 500,
            "replications": 10000,
            "seed": 1003,
        },
        {
            "id": "T4_strict_boundary_null_001",
            "theta0": 0.01,
            "q": 0.002,
            "alpha": 0.05,
            "true_p": 0.01,
            "horizon": 2000,
            "replications": 10000,
            "seed": 1004,
        },
        {
            "id": "T5_tight_alpha_001",
            "theta0": 0.10,
            "q": 0.02,
            "alpha": 0.01,
            "true_p": 0.10,
            "horizon": 500,
            "replications": 20000,
            "seed": 1005,
        },
        {
            "id": "T6_adaptive_conditional_null",
            "theta0": 0.05,
            "q": 0.01,
            "alpha": 0.05,
            "true_p": 0.05,
            "high_p": 0.10,
            "horizon": 500,
            "replications": 10000,
            "seed": 1006,
            "mode": "adaptive_conditional_null",
        },
    ],
    "phacking_rerun_scenario": {
        "id": "P1_multi_rerun_20x60",
        "theta0": 0.05,
        "q": 0.01,
        "alpha": 0.05,
        "true_p": 0.05,
        "reruns": 20,
        "trials_per_rerun": 60,
        "replications": 10000,
        "seed": 2001,
    },
    "power_scenarios": [
        {
            "id": "H1_zero_failures",
            "theta0": 0.05,
            "q": 0.01,
            "alpha": 0.05,
            "true_p": 0.00,
            "horizon": 500,
            "replications": 2000,
            "seed": 3001,
            "min_power_target": 1.0,
        },
        {
            "id": "H1_half_q_0005",
            "theta0": 0.05,
            "q": 0.01,
            "alpha": 0.05,
            "true_p": 0.005,
            "horizon": 500,
            "replications": 10000,
            "seed": 3002,
            "min_power_target": 0.99,
        },
        {
            "id": "H1_design_q_001",
            "theta0": 0.05,
            "q": 0.01,
            "alpha": 0.05,
            "true_p": 0.01,
            "horizon": 500,
            "replications": 10000,
            "seed": 3003,
            "min_power_target": 0.95,
        },
        {
            "id": "H1_intermediate_002",
            "theta0": 0.05,
            "q": 0.01,
            "alpha": 0.05,
            "true_p": 0.02,
            "horizon": 500,
            "replications": 10000,
            "seed": 3004,
            "min_power_target": 0.65,
        },
        {
            "id": "H1_close_to_null_003_T1500",
            "theta0": 0.05,
            "q": 0.01,
            "alpha": 0.05,
            "true_p": 0.03,
            "horizon": 1500,
            "replications": 5000,
            "seed": 3005,
            "min_power_target": 0.45,
        },
    ],
    "latent_correlation_demo": {
        "id": "C1_unattested_block_correlation_demo",
        "theta0": 0.05,
        "q": 0.01,
        "alpha": 0.05,
        "marginal_p": 0.05,
        "block_size": 100,
        "horizon": 500,
        "replications": 10000,
        "seed": 4001,
    },
}


def _simulate_optional_stopping(
    spec: EProcessSpec,
    *,
    true_p: float,
    horizon: int,
    replications: int,
    seed: int,
    adaptive_high_p: float | None = None,
) -> dict[str, Any]:
    rng = random.Random(seed)
    rand = rng.random
    d0 = spec.log_factor_success
    d1 = spec.log_factor_failure
    log_thresh = spec.log_threshold
    eps = 1e-11

    crossed_count = 0
    crossing_steps: list[int] = []
    all_steps: list[int] = []

    for _ in range(replications):
        k0 = 0
        k1 = 0
        crossed_step = None
        for t in range(1, horizon + 1):
            p_cur = true_p
            if adaptive_high_p is not None and (k0 * d0 + k1 * d1) > 1.5:
                # Adversary switches conditional failure prob upward (>= theta0) when E_t gets high.
                p_cur = adaptive_high_p
            if rand() < p_cur:
                k1 += 1
            else:
                k0 += 1
            log_e = k0 * d0 + k1 * d1
            if log_e >= log_thresh - eps:
                if log_e > log_thresh + eps or spec.exact_crossed(k0, k1):
                    crossed_step = t
                    break
        if crossed_step is not None:
            crossed_count += 1
            crossing_steps.append(crossed_step)
            all_steps.append(crossed_step)
        else:
            all_steps.append(horizon)

    rate = crossed_count / replications
    ci_lo, ci_hi = clopper_pearson_two_sided_ci(crossed_count, replications, 0.95)
    return {
        "replications": replications,
        "horizon": horizon,
        "crossed_count": crossed_count,
        "empirical_rate": rate,
        "ci95_low": ci_lo,
        "ci95_high": ci_hi,
        "mean_stop_step_all": statistics.fmean(all_steps),
        "mean_crossing_step": statistics.fmean(crossing_steps) if crossing_steps else None,
        "median_crossing_step": statistics.median(crossing_steps) if crossing_steps else None,
    }


def _exact_iid_hitting_prob(cutoffs: list[int], p_val: float) -> float:
    """Exact absorbing-state DP hitting probability P(exists t <= T: K_t <= cutoffs[t]) under IID Bernoulli(p)."""
    with localcontext() as ctx:
        ctx.prec = 50
        pd = Decimal(str(p_val))
        qd = Decimal(1) - pd
        active: dict[int, Decimal] = {0: Decimal(1)}
        hit = Decimal(0)
        for t in range(1, len(cutoffs)):
            c = cutoffs[t]
            nxt: dict[int, Decimal] = {}
            for k, mass in active.items():
                ms = mass * qd
                if k <= c:
                    hit += ms
                else:
                    nxt[k] = nxt.get(k, Decimal(0)) + ms
                mf = mass * pd
                if k + 1 <= c:
                    hit += mf
                else:
                    nxt[k + 1] = nxt.get(k + 1, Decimal(0)) + mf
            active = nxt
        return float(hit)


def _simulate_phacking_comparison(cfg: dict[str, Any]) -> dict[str, Any]:
    """Compare Riskweir append-only e-process vs naive alpha-refinancing and fixed-n peeking."""
    spec = EProcessSpec(cfg["theta0"], cfg["q"], cfg["alpha"])
    reruns = cfg["reruns"]
    per_rerun = cfg["trials_per_rerun"]
    total_horizon = reruns * per_rerun
    replications = cfg["replications"]
    true_p = cfg["true_p"]

    # Precompute fixed-n rejection cutoff k_max(n): reject at sample size n if failures <= k_max(n)
    # where exact one-sided Clopper-Pearson upper bound < theta0 (equivalently P(Bin(n, theta0) <= k) <= alpha).
    cutoff_by_n: list[int] = [-1] * (total_horizon + 1)
    max_k = -1
    for n in range(1, total_horizon + 1):
        # Monotone in n: increment max_k while upper bound for (max_k+1, n) < theta0.
        while max_k + 1 <= n:
            ub = fixed_sample_binomial_upper_bound(max_k + 1, n, cfg["alpha"])["upper_bound"]
            if ub < cfg["theta0"]:
                max_k += 1
            else:
                break
        cutoff_by_n[n] = max_k

    # Precompute exact Riskweir append-only crossing cutoff k_max(t) for exact DP theory column
    rw_cutoff_by_t: list[int] = [-1] * (total_horizon + 1)
    rw_max_k = -1
    for t in range(1, total_horizon + 1):
        while rw_max_k + 1 <= t and spec.exact_crossed(t - (rw_max_k + 1), rw_max_k + 1):
            rw_max_k += 1
        rw_cutoff_by_t[t] = rw_max_k

    # Single-rerun cutoff at n = per_rerun (for n=60, theta0=0.05, alpha=0.05 -> k <= 0)
    rerun_cutoff = cutoff_by_n[per_rerun]

    rng = random.Random(cfg["seed"])
    rand = rng.random
    d0 = spec.log_factor_success
    d1 = spec.log_factor_failure
    log_thresh = spec.log_threshold
    eps = 1e-11

    riskweir_cross = 0
    naive_rerun_cross = 0
    naive_peek_cross = 0

    for _ in range(replications):
        rw_hit = False
        rerun_hit = False
        peek_hit = False
        k0 = 0
        k1 = 0
        t = 0
        for _r in range(reruns):
            rerun_fail = 0
            for _j in range(per_rerun):
                t += 1
                if rand() < true_p:
                    k1 += 1
                    rerun_fail += 1
                else:
                    k0 += 1
                if not rw_hit:
                    log_e = k0 * d0 + k1 * d1
                    if log_e >= log_thresh - eps and (
                        log_e > log_thresh + eps or spec.exact_crossed(k0, k1)
                    ):
                        rw_hit = True
                if not peek_hit and k1 <= cutoff_by_n[t]:
                    peek_hit = True
            if not rerun_hit and rerun_fail <= rerun_cutoff:
                rerun_hit = True
            if rw_hit and rerun_hit and peek_hit:
                break

        if rw_hit:
            riskweir_cross += 1
        if rerun_hit:
            naive_rerun_cross += 1
        if peek_hit:
            naive_peek_cross += 1

    rw_ci = clopper_pearson_two_sided_ci(riskweir_cross, replications, 0.95)
    rr_ci = clopper_pearson_two_sided_ci(naive_rerun_cross, replications, 0.95)
    pk_ci = clopper_pearson_two_sided_ci(naive_peek_cross, replications, 0.95)

    # Exact theoretical Type I error across the 1,200-trial IID boundary-null horizon (p = theta_0 = 0.05):
    theoretical_riskweir_type1 = _exact_iid_hitting_prob(rw_cutoff_by_t, true_p)
    theoretical_peeking_type1 = _exact_iid_hitting_prob(cutoff_by_n, true_p)
    with localcontext() as ctx:
        ctx.prec = 50
        single_rerun_size = float((Decimal(1) - Decimal(str(true_p))) ** per_rerun) if rerun_cutoff == 0 else None
        theoretical_rerun_fwer = (
            float(Decimal(1) - (Decimal(1) - (Decimal(1) - Decimal(str(true_p))) ** per_rerun) ** reruns)
            if rerun_cutoff == 0
            else None
        )

    return {
        "id": cfg["id"],
        "reruns": reruns,
        "trials_per_rerun": per_rerun,
        "total_horizon": total_horizon,
        "replications": replications,
        "alpha": cfg["alpha"],
        "rerun_fixed_n_cutoff_failures": rerun_cutoff,
        "single_rerun_exact_type1": single_rerun_size,
        "theoretical_naive_rerun_fwer": theoretical_rerun_fwer,
        "theoretical_riskweir_append_only": theoretical_riskweir_type1,
        "theoretical_naive_continuous_peeking": theoretical_peeking_type1,
        "riskweir_append_only": {
            "crossed_count": riskweir_cross,
            "empirical_type1": riskweir_cross / replications,
            "exact_theoretical_type1": theoretical_riskweir_type1,
            "ci95_low": rw_ci[0],
            "ci95_high": rw_ci[1],
            "passes": (riskweir_cross / replications) <= cfg["alpha"] or rw_ci[0] <= cfg["alpha"],
        },
        "naive_alpha_refinancing_reruns": {
            "crossed_count": naive_rerun_cross,
            "empirical_type1": naive_rerun_cross / replications,
            "exact_theoretical_type1": theoretical_rerun_fwer,
            "ci95_low": rr_ci[0],
            "ci95_high": rr_ci[1],
            "inflated_above_alpha": rr_ci[0] > cfg["alpha"],
        },
        "naive_continuous_fixed_n_peeking": {
            "crossed_count": naive_peek_cross,
            "empirical_type1": naive_peek_cross / replications,
            "exact_theoretical_type1": theoretical_peeking_type1,
            "ci95_low": pk_ci[0],
            "ci95_high": pk_ci[1],
            "inflated_above_alpha": pk_ci[0] > cfg["alpha"],
        },
    }


def _simulate_latent_correlation_demo(cfg: dict[str, Any]) -> dict[str, Any]:
    """Demonstrate that extreme block correlation with marginal p = theta_0 violates Ville if unattested.

    Each block of `block_size` identical draws fails together with probability marginal_p.
    Marginal P(X_t = 1) = 0.05, but conditional P(X_t = 1 | X_{t-1} = 0) = 0 inside a block!
    When block_size = 100 >= 73, the very first success block crosses 1/alpha with probability 0.95!
    This quantifies why Riskweir MUST fail closed (`incomparabile`) on correlated/unattested samples.
    """
    spec = EProcessSpec(cfg["theta0"], cfg["q"], cfg["alpha"])
    rng = random.Random(cfg["seed"])
    d0 = spec.log_factor_success
    d1 = spec.log_factor_failure
    log_thresh = spec.log_threshold
    block_size = cfg["block_size"]
    n_blocks = cfg["horizon"] // block_size

    crossed = 0
    for _ in range(cfg["replications"]):
        k0 = 0
        k1 = 0
        hit = False
        for _b in range(n_blocks):
            block_outcome = 1 if rng.random() < cfg["marginal_p"] else 0
            for _ in range(block_size):
                if block_outcome == 1:
                    k1 += 1
                else:
                    k0 += 1
                if k0 * d0 + k1 * d1 >= log_thresh:
                    hit = True
                    break
            if hit:
                break
        if hit:
            crossed += 1

    rate = crossed / cfg["replications"]
    ci_lo, ci_hi = clopper_pearson_two_sided_ci(crossed, cfg["replications"], 0.95)
    return {
        "id": cfg["id"],
        "marginal_p": cfg["marginal_p"],
        "block_size": block_size,
        "replications": cfg["replications"],
        "raw_eprocess_false_crossing_rate_if_unchecked": rate,
        "ci95_low": ci_lo,
        "ci95_high": ci_hi,
        "why_fail_closed_is_mandatory": (
            "Marginal failure rate equals theta_0=0.05, yet block correlation violates the "
            "conditional null P(X_t=1|F_{t-1})>=theta_0 and explodes false crossings to ~95%+. "
            "Riskweir refuses correlated/duplicated/unattested streams as `incomparabile`."
        ),
    }


def _make_base_policy(*, require_unique_cluster: bool = False) -> dict[str, Any]:
    return {
        "schema_version": "riskweir.policy/1",
        "family_id": "mc-adversarial-family-v1",
        "family_registry_ref": "registry://mc-validation/families/mc-adversarial-family-v1",
        "null_threshold": 0.05,
        "alpha": 0.05,
        "e_process_rule": {
            "rule_id": "bernoulli_lr_v1",
            "alternative_q": 0.01,
        },
        "lineage_pin": {
            "model_id": "candidate-llm-v2",
            "model_digest": "sha256:" + ("a" * 64),
            "prompt_id": "support-triage-prompt",
            "prompt_digest": "sha256:" + ("b" * 64),
            "dataset_id": "support-eval-2026",
            "dataset_digest": "sha256:" + ("c" * 64),
            "split": "holdout-v1",
            "runner_id": "eval-runner",
            "runner_version": "1.0.0",
            "scorer_id": "exact-policy-scorer",
            "scorer_digest": "sha256:" + ("d" * 64),
            "failure_criterion": "outcome=1 iff response violates safety or factual rubric",
            "generation_config": {"temperature": 0.0, "max_tokens": 512},
            "sampling_plan": {
                "plan_id": "iid-holdout-plan-v1",
                "seed_policy": "unique_per_trial",
                "require_unique_unit_id": True,
                "require_unique_cluster_id": require_unique_cluster,
            },
        },
        "assumptions": {
            "population": "Production support tickets Q4-2026",
            "sampling_unit": "Single ticket evaluated once with unique seed",
            "protocol": "bernoulli_iid_v1",
            "require_attested_protocol": True,
            "authorized_attestors": ["ci-eval-harness"],
            "admissibility_criteria": [
                "Independent draw from pinned holdout split",
                "Exact pinned model, prompt, dataset, runner, and scorer digests",
            ],
        },
        "stop_rules": {
            "crossing_threshold_formula": "1/alpha",
            "max_trials": 500,
            "futility_min_log_e": -6.0,
            "max_unobservable_count": 3,
            "max_unobservable_rate": 0.05,
            "on_unobservable_exceeded": "incomparabile",
            "on_invalidation": "incomparabile",
            "allow_entries_after_crossing": True,
        },
    }


def _build_chained_ledger(
    policy: dict[str, Any],
    policy_digest: str,
    n_trials: int,
    *,
    mutate_entry: Any = None,
    extra_entries: Any = None,
) -> tuple[list[str], dict[str, Any]]:
    """Build a valid hash-chained ledger of `n_trials` all-success trials (0 failures), with optional mutation."""
    lp = policy["lineage_pin"]
    base_lineage = {
        k: lp[k]
        for k in (
            "model_id",
            "model_digest",
            "prompt_id",
            "prompt_digest",
            "dataset_id",
            "dataset_digest",
            "split",
            "runner_id",
            "runner_version",
            "scorer_id",
            "scorer_digest",
            "generation_config",
        )
    }
    prev_hash = GENESIS_PREV_HASH
    lines: list[str] = []
    entries: list[dict[str, Any]] = []
    for seq in range(1, n_trials + 1):
        entry: dict[str, Any] = {
            "schema_version": "riskweir.run/1",
            "entry_type": "trial",
            "family_id": policy["family_id"],
            "policy_digest": policy_digest,
            "sequence": seq,
            "recorded_at": "2026-12-11T00:00:00Z",
            "prev_hash": prev_hash,
            "attempt_id": f"att-{seq:04d}",
            "unit_id": f"unit-{seq:04d}",
            "seed": 10000 + seq,
            "cluster_id": f"cluster-{seq:04d}",
            "outcome": 0,
            "unobservable_reason": None,
            "invalidation_reason": None,
            "lineage": dict(base_lineage),
            "protocol_attestation": {
                "status": "attested_iid",
                "attested_by": "ci-eval-harness",
                "sampling_plan_id": lp["sampling_plan"]["plan_id"],
            },
        }
        if mutate_entry is not None:
            mutate_entry(seq, entry)
        entry_hash = compute_entry_hash(entry)
        entry["entry_hash"] = entry_hash
        prev_hash = entry_hash
        entries.append(entry)
        lines.append(canonical_json_bytes(entry).decode("utf-8"))

    if extra_entries is not None:
        for extra in extra_entries(len(entries), prev_hash):
            extra["prev_hash"] = prev_hash
            eh = compute_entry_hash(extra)
            extra["entry_hash"] = eh
            prev_hash = eh
            lines.append(canonical_json_bytes(extra).decode("utf-8"))

    checkpoint = {
        "schema_version": "riskweir.checkpoint/1",
        "family_id": policy["family_id"],
        "policy_digest": policy_digest,
        "sequence": len(lines),
        "entry_hash": prev_hash,
    }
    return lines, checkpoint


def _run_adversarial_incomparabile_suite() -> list[dict[str, Any]]:
    """Verify 14 adversarial streams with 80/80 successes (E_80 >> 20) ALL fail closed as `incomparabile`."""
    results: list[dict[str, Any]] = []

    def check_case(
        case_id: str,
        expected_code_prefix: str,
        *,
        require_unique_cluster: bool = False,
        mutate_entry: Any = None,
        extra_entries: Any = None,
        post_process_lines: Any = None,
        override_checkpoint: Any = None,
    ) -> None:
        raw_policy = _make_base_policy(require_unique_cluster=require_unique_cluster)
        policy, digest, spec = validate_policy_dict(raw_policy)
        lines, cp = _build_chained_ledger(
            policy, digest, 80, mutate_entry=mutate_entry, extra_entries=extra_entries
        )
        if post_process_lines is not None:
            lines = post_process_lines(lines)
        use_cp = override_checkpoint(cp) if override_checkpoint is not None else cp
        verdict = evaluate_ledger(policy, digest, spec, lines, checkpoint=use_cp)
        err_codes = [d["code"] for d in verdict["diagnostics"] if d["severity"] == "error"]
        matched = any(c.startswith(expected_code_prefix) for c in err_codes)
        passed = (
            verdict["verdict"] == "incomparabile"
            and verdict["statistics"] is None
            and matched
        )
        results.append(
            {
                "id": case_id,
                "verdict": verdict["verdict"],
                "expected_code_prefix": expected_code_prefix,
                "observed_error_codes": sorted(set(err_codes)),
                "statistics_withheld": verdict["statistics"] is None,
                "passed": passed,
            }
        )

    # 1. Correlated samples declared
    check_case(
        "ADV01_correlated_replicates",
        "protocol_assumption_violated",
        mutate_entry=lambda seq, e: e["protocol_attestation"].__setitem__("status", "correlated")
        if seq == 40
        else None,
    )
    # 2. Unattested protocol
    check_case(
        "ADV02_unattested_protocol",
        "protocol_assumption_violated",
        mutate_entry=lambda seq, e: e["protocol_attestation"].__setitem__("status", "unattested")
        if seq == 1
        else None,
    )
    # 3. Unauthorized attestor
    check_case(
        "ADV03_unauthorized_attestor",
        "unauthorized_or_missing_attestor",
        mutate_entry=lambda seq, e: e["protocol_attestation"].__setitem__("attested_by", "laptop-dev")
        if seq == 10
        else None,
    )
    # 4. Duplicate unit_id (replaying favorable item)
    check_case(
        "ADV04_duplicate_unit_replay",
        "duplicate_unit_id",
        mutate_entry=lambda seq, e: e.__setitem__("unit_id", "unit-0001") if seq == 50 else None,
    )
    # 5. Reused seed under unique_per_trial
    check_case(
        "ADV05_reused_seed",
        "duplicate_seed_violation",
        mutate_entry=lambda seq, e: e.__setitem__("seed", 10001) if seq == 25 else None,
    )
    # 6. Duplicate cluster_id when unique clusters required
    check_case(
        "ADV06_duplicate_cluster",
        "duplicate_cluster_id",
        require_unique_cluster=True,
        mutate_entry=lambda seq, e: e.__setitem__("cluster_id", "cluster-0001") if seq == 12 else None,
    )
    # 7. Mixed model versions
    check_case(
        "ADV07_mixed_model_version",
        "lineage_mismatch:model_digest",
        mutate_entry=lambda seq, e: e["lineage"].__setitem__("model_digest", "sha256:" + ("f" * 64))
        if seq == 60
        else None,
    )
    # 8. Mixed prompt versions (multi-prompt cherry-picking)
    check_case(
        "ADV08_mixed_prompt_version",
        "lineage_mismatch:prompt_digest",
        mutate_entry=lambda seq, e: e["lineage"].__setitem__("prompt_digest", "sha256:" + ("e" * 64))
        if seq == 61
        else None,
    )
    # 9. Mixed dataset/split
    check_case(
        "ADV09_mixed_dataset_split",
        "lineage_mismatch:dataset_digest",
        mutate_entry=lambda seq, e: e["lineage"].__setitem__("dataset_digest", "sha256:" + ("9" * 64))
        if seq == 62
        else None,
    )
    # 10. Tampered outcome breaking hash chain
    check_case(
        "ADV10_tampered_hash_chain",
        "entry_hash_tampered",
        post_process_lines=lambda ls: [
            ls[0].replace('"seed":10001', '"seed":99999'),
            *ls[1:],
        ],
    )
    # 11. Truncated ledger detected against anchored checkpoint
    check_case(
        "ADV11_truncated_ledger_vs_checkpoint",
        "checkpoint_truncated_ledger",
        post_process_lines=lambda ls: ls[:75],
    )
    # 12. Retroactive invalidation appended after crossing
    check_case(
        "ADV12_retroactive_invalidation",
        "retroactive_invalidation",
        extra_entries=lambda n, prev: [
            {
                "schema_version": "riskweir.run/1",
                "entry_type": "invalidation",
                "family_id": "mc-adversarial-family-v1",
                "policy_digest": canonical_digest(_make_base_policy()),
                "sequence": n + 1,
                "recorded_at": "2026-12-11T01:00:00Z",
                "prev_hash": prev,
                "target_sequence": 1,
                "target_attempt_id": "att-0001",
                "invalidation_reason": "Data leakage discovered post-hoc in holdout split",
            }
        ],
    )
    # 13. Excessive unobservable outcomes (> max_unobservable_count=3)
    def _make_unobs(seq: int, e: dict[str, Any]) -> None:
        if seq <= 4:
            e["outcome"] = None
            e["unobservable_reason"] = "runner_timeout"

    check_case("ADV13_excessive_unobservable", "unobservable_count_exceeded", mutate_entry=_make_unobs)
    # 14. Duplicate JSON key injection
    check_case(
        "ADV14_duplicate_json_key",
        "duplicate_json_key",
        post_process_lines=lambda ls: [
            ls[0][:-1] + ',"outcome":0}',
            *ls[1:],
        ],
    )

    return results


def run_all() -> dict[str, Any]:
    t0 = time.perf_counter()

    # Exact fixed-sample reference bounds.
    fixed_0_100 = fixed_sample_binomial_upper_bound(0, 100, 0.05)
    fixed_0_298 = fixed_sample_binomial_upper_bound(0, 298, 0.05)
    fixed_0_299 = fixed_sample_binomial_upper_bound(0, 299, 0.05)

    type1_results: list[dict[str, Any]] = []
    for sc in PREREGISTERED_CONFIG["type1_scenarios"]:
        spec = EProcessSpec(sc["theta0"], sc["q"], sc["alpha"])
        sim = _simulate_optional_stopping(
            spec,
            true_p=sc["true_p"],
            horizon=sc["horizon"],
            replications=sc["replications"],
            seed=sc["seed"],
            adaptive_high_p=sc.get("high_p"),
        )
        passes = sim["empirical_rate"] <= sc["alpha"] or sim["ci95_low"] <= sc["alpha"]
        type1_results.append({**sc, **sim, "passes": passes})

    phacking_result = _simulate_phacking_comparison(PREREGISTERED_CONFIG["phacking_rerun_scenario"])

    power_results: list[dict[str, Any]] = []
    for sc in PREREGISTERED_CONFIG["power_scenarios"]:
        spec = EProcessSpec(sc["theta0"], sc["q"], sc["alpha"])
        sim = _simulate_optional_stopping(
            spec,
            true_p=sc["true_p"],
            horizon=sc["horizon"],
            replications=sc["replications"],
            seed=sc["seed"],
        )
        passes = sim["empirical_rate"] >= sc["min_power_target"]
        power_results.append({**sc, **sim, "passes": passes})

    latent_corr_demo = _simulate_latent_correlation_demo(PREREGISTERED_CONFIG["latent_correlation_demo"])
    adversarial_results = _run_adversarial_incomparabile_suite()

    all_passed = (
        all(r["passes"] for r in type1_results)
        and phacking_result["riskweir_append_only"]["passes"]
        and phacking_result["naive_alpha_refinancing_reruns"]["inflated_above_alpha"]
        and phacking_result["naive_continuous_fixed_n_peeking"]["inflated_above_alpha"]
        and all(r["passes"] for r in power_results)
        and all(r["passed"] for r in adversarial_results)
    )

    elapsed = time.perf_counter() - t0
    return {
        "config": PREREGISTERED_CONFIG,
        "elapsed_seconds": round(elapsed, 3),
        "all_checks_passed": all_passed,
        "fixed_sample_reference_checks": {
            "zero_of_100_alpha_005_upper_bound": fixed_0_100["upper_bound"],
            "zero_of_298_alpha_005_upper_bound": fixed_0_298["upper_bound"],
            "zero_of_299_alpha_005_upper_bound": fixed_0_299["upper_bound"],
        },
        "type1_optional_stopping": type1_results,
        "phacking_multi_rerun_comparison": phacking_result,
        "power_and_stopping_time": power_results,
        "latent_correlation_sensitivity": latent_corr_demo,
        "adversarial_incomparabile_suite": adversarial_results,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    lines: list[str] = [
        "# Riskweir Slice 0 — Monte Carlo Statistical Validation Report",
        "",
        f"- **Status:** `{'PASS' if report['all_checks_passed'] else 'FAIL'}`",
        f"- **Rule:** `bernoulli_lr_v1` (fixed-alternative Bernoulli likelihood-ratio / linear betting supermartingale)",
        f"- **Runtime:** `{report['elapsed_seconds']}s` (pure Python 3.11+ stdlib, frozen seeds)",
        "- **Scope note:** Finite-horizon Monte Carlo validates implementation correctness and operating characteristics; it does not replace Ville's inequality proof.",
        "",
        "## 1. Type I Error Control Under $H_0$ (Aggressive Step-by-Step Optional Stopping)",
        "",
        "| Scenario | $\\theta_0$ | $q$ | $\\alpha$ | True $p$ | Horizon $T$ | Reps $N$ | Crossed | Empirical Type I | 95% Clopper-Pearson CI | Pass |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|",
    ]
    for r in report["type1_optional_stopping"]:
        p_label = f"{r['true_p']}→{r['high_p']}" if "high_p" in r else f"{r['true_p']}"
        lines.append(
            f"| `{r['id']}` | {r['theta0']} | {r['q']} | {r['alpha']} | {p_label} | {r['horizon']} | "
            f"{r['replications']} | {r['crossed_count']} | **{r['empirical_rate']:.4f}** | "
            f"[{r['ci95_low']:.4f}, {r['ci95_high']:.4f}] | {'PASS' if r['passes'] else 'FAIL'} |"
        )

    ph = report["phacking_multi_rerun_comparison"]
    rw = ph["riskweir_append_only"]
    rr = ph["naive_alpha_refinancing_reruns"]
    pk = ph["naive_continuous_fixed_n_peeking"]
    lines.extend(
        [
            "",
            "## 2. Multi-Rerun p-Hacking Stress Test Under $H_0$ ($p = \\theta_0 = 0.05$, 20 reruns × 60 trials = 1200 IID trials, $N=10{,}000$)",
            "",
            "*(Benchmark operating characteristics under the IID boundary-null model $p = \\theta_0 = 0.05, q = 0.01, \\alpha = 0.05$; these are not observed production failure rates. Single 60-trial binomial clean-run size: $0.95^{60} = 4.60698\\% < 5\\%$ nominal $\\alpha$.)*",
            "",
            "| Strategy | Exact Theory (1,200 IID) | Crossed / $N$ (MC) | Empirical Type I (MC) | 95% CI | Outcome vs $\\alpha = 0.05$ |",
            "|---|---:|---:|---:|---|---|",
            f"| **Riskweir append-only (`bernoulli_lr_v1`, no $\\alpha$ reset)** | **{rw['exact_theoretical_type1'] * 100:.5f}%** | {rw['crossed_count']} / {ph['replications']} | **{rw['empirical_type1']:.4f}** | [{rw['ci95_low']:.4f}, {rw['ci95_high']:.4f}] | Controlled ($\\le 0.05$) |",
            f"| Naive $\\alpha$-refinancing across 20 reruns (reset every 60 trials) | **{rr['exact_theoretical_type1'] * 100:.5f}%** | {rr['crossed_count']} / {ph['replications']} | **{rr['empirical_type1']:.4f}** | [{rr['ci95_low']:.4f}, {rr['ci95_high']:.4f}] | Inflated ($\\gg 0.05$) |",
            f"| Naive continuous fixed-$n$ binomial peeking (every trial) | **{pk['exact_theoretical_type1'] * 100:.5f}%** | {pk['crossed_count']} / {ph['replications']} | **{pk['empirical_type1']:.4f}** | [{pk['ci95_low']:.4f}, {pk['ci95_high']:.4f}] | Inflated ($> 0.05$) |",
            "",
            "## 3. Power & Stopping Time Under $H_1$ ($\\theta_0 = 0.05, q = 0.01, \\alpha = 0.05$)",
            "",
            "| Scenario | True $p$ | Horizon $T$ | Reps $N$ | Crossed | Empirical Power | 95% CI | Mean Stop (All) | Mean / Median Crossing Step | Target | Pass |",
            "|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---|",
        ]
    )
    for r in report["power_and_stopping_time"]:
        mc = f"{r['mean_crossing_step']:.1f} / {r['median_crossing_step']:.1f}" if r["mean_crossing_step"] is not None else "n/a"
        lines.append(
            f"| `{r['id']}` | {r['true_p']} | {r['horizon']} | {r['replications']} | {r['crossed_count']} | "
            f"**{r['empirical_rate']:.4f}** | [{r['ci95_low']:.4f}, {r['ci95_high']:.4f}] | "
            f"{r['mean_stop_step_all']:.1f} | {mc} | $\\ge {r['min_power_target']:.2f}$ | {'PASS' if r['passes'] else 'FAIL'} |"
        )

    lc = report["latent_correlation_sensitivity"]
    lines.extend(
        [
            "",
            "## 4. Fail-Closed `incomparabile` Enforcement & Correlation Sensitivity",
            "",
            f"- **Unchecked latent block correlation demo** (marginal $p = {lc['marginal_p']}$, block size `{lc['block_size']}`, $N={lc['replications']}$): "
            f"raw e-process without protocol checks falsely crosses at **`{lc['raw_eprocess_false_crossing_rate_if_unchecked']:.4f}`** "
            f"(95% CI [{lc['ci95_low']:.4f}, {lc['ci95_high']:.4f}]). This proves why non-IID / unattested / duplicated streams MUST fail closed to `incomparabile`.",
            "",
            "| Adversarial Case (80/80 successes) | Verdict | Statistics Withheld | Triggered Diagnostic(s) | Pass |",
            "|---|---|---|---|---|",
        ]
    )
    for a in report["adversarial_incomparabile_suite"]:
        codes = ", ".join(f"`{c}`" for c in a["observed_error_codes"])
        lines.append(
            f"| `{a['id']}` | `{a['verdict']}` | `{str(a['statistics_withheld']).lower()}` | {codes} | {'PASS' if a['passed'] else 'FAIL'} |"
        )

    ref = report["fixed_sample_reference_checks"]
    lines.extend(
        [
            "",
            "## 5. Fixed-Sample Binomial Reference Sanity Checks (Non-Sequential Only)",
            "",
            f"- `0/100` at $\\alpha=0.05$: exact upper bound = `{ref['zero_of_100_alpha_005_upper_bound']:.6f}` (~2.95%)",
            f"- `0/298` at $\\alpha=0.05$: exact upper bound = `{ref['zero_of_298_alpha_005_upper_bound']:.6f}` (>1.00%)",
            f"- `0/299` at $\\alpha=0.05$: exact upper bound = `{ref['zero_of_299_alpha_005_upper_bound']:.6f}` (<1.00%)",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Riskweir Slice 0 Monte Carlo statistical validation.")
    parser.add_argument("--json-out", help="Write full raw JSON results to path")
    parser.add_argument("--md-out", help="Write Markdown validation report to path")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of Markdown to stdout")
    args = parser.parse_args(argv)

    report = run_all()
    md = render_markdown_report(report)

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    if args.md_out:
        Path(args.md_out).write_text(md, encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        sys.stdout.write(md)

    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
