#!/usr/bin/env python3
"""Unit and integration tests for Riskweir Slice 0 (e-process math) and Slice 1 (CLI & ledger)."""

from __future__ import annotations

import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from eprocess import (  # noqa: E402
    BernoulliLikelihoodRatioEProcess,
    DuplicateKeyError,
    EProcessSpec,
    GENESIS_PREV_HASH,
    RiskweirMathError,
    canonical_digest,
    canonical_json_bytes,
    compute_entry_hash,
    evaluate_sequence,
    fixed_sample_binomial_upper_bound,
    hand_vectors,
    loads_strict_json,
)
from riskweir import (  # noqa: E402
    EXIT_INCOMPARABILE,
    EXIT_PROSEGUI,
    EXIT_SOGLIA_SUPERATA,
    EXIT_TOOL_ERROR,
    PolicyError,
    evaluate_ledger,
    main as cli_main,
    validate_policy_dict,
)


def _sample_policy(
    *,
    max_trials: int | None = 500,
    futility_min_log_e: float | None = -6.0,
    allow_entries_after_crossing: bool = False,
    seed_policy: str = "unique_per_trial",
    expected_seeds: list[Any] | None = None,
    require_unique_cluster_id: bool = False,
) -> dict[str, Any]:
    sp: dict[str, Any] = {
        "plan_id": "test-plan-v1",
        "seed_policy": seed_policy,
        "require_unique_unit_id": True,
        "require_unique_cluster_id": require_unique_cluster_id,
    }
    if expected_seeds is not None:
        sp["expected_seeds"] = expected_seeds
    return {
        "schema_version": "riskweir.policy/1",
        "family_id": "test-family-v1",
        "family_registry_ref": "registry://test/families/test-family-v1",
        "null_threshold": 0.05,
        "alpha": 0.05,
        "e_process_rule": {"rule_id": "bernoulli_lr_v1", "alternative_q": 0.01},
        "lineage_pin": {
            "model_id": "model-a",
            "model_digest": "sha256:" + ("1" * 64),
            "prompt_id": "prompt-a",
            "prompt_digest": "sha256:" + ("2" * 64),
            "dataset_id": "ds-a",
            "dataset_digest": "sha256:" + ("3" * 64),
            "split": "holdout",
            "runner_id": "runner-a",
            "runner_version": "1.0.0",
            "scorer_id": "scorer-a",
            "scorer_digest": "sha256:" + ("4" * 64),
            "failure_criterion": "outcome=1 on error",
            "generation_config": {"temperature": 0.0},
            "sampling_plan": sp,
        },
        "assumptions": {
            "population": "test population",
            "sampling_unit": "single item",
            "protocol": "bernoulli_iid_v1",
            "require_attested_protocol": True,
            "authorized_attestors": ["ci-runner"],
            "admissibility_criteria": ["iid draw"],
        },
        "stop_rules": {
            "crossing_threshold_formula": "1/alpha",
            "max_trials": max_trials,
            "futility_min_log_e": futility_min_log_e,
            "max_unobservable_count": 2,
            "max_unobservable_rate": 0.1,
            "on_unobservable_exceeded": "incomparabile",
            "on_invalidation": "incomparabile",
            "allow_entries_after_crossing": allow_entries_after_crossing,
        },
    }


def _lineage_from_policy(policy: dict[str, Any]) -> dict[str, Any]:
    lp = policy["lineage_pin"]
    return {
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


def _make_ledger(
    policy: dict[str, Any],
    outcomes: list[int | None],
    *,
    mutate: Any = None,
) -> tuple[str, list[str], dict[str, Any]]:
    policy_obj, digest, _ = validate_policy_dict(policy)
    lin = _lineage_from_policy(policy_obj)
    prev = GENESIS_PREV_HASH
    lines: list[str] = []
    for idx, out in enumerate(outcomes, start=1):
        entry: dict[str, Any] = {
            "schema_version": "riskweir.run/1",
            "entry_type": "trial",
            "family_id": policy_obj["family_id"],
            "policy_digest": digest,
            "sequence": idx,
            "recorded_at": "2026-12-11T00:00:00Z",
            "prev_hash": prev,
            "attempt_id": f"att-{idx:04d}",
            "unit_id": f"unit-{idx:04d}",
            "seed": 1000 + idx,
            "cluster_id": f"cl-{idx:04d}",
            "outcome": out,
            "unobservable_reason": "timeout" if out is None else None,
            "invalidation_reason": None,
            "lineage": dict(lin),
            "protocol_attestation": {
                "status": "attested_iid",
                "attested_by": "ci-runner",
                "sampling_plan_id": policy_obj["lineage_pin"]["sampling_plan"]["plan_id"],
            },
        }
        if mutate is not None:
            mutate(idx, entry)
        eh = compute_entry_hash(entry)
        entry["entry_hash"] = eh
        prev = eh
        lines.append(canonical_json_bytes(entry).decode("utf-8"))

    cp = {
        "schema_version": "riskweir.checkpoint/1",
        "family_id": policy_obj["family_id"],
        "policy_digest": digest,
        "sequence": len(lines),
        "entry_hash": prev,
    }
    return digest, lines, cp


class TestEProcessMath(unittest.TestCase):
    def test_hand_vectors(self) -> None:
        for vec in hand_vectors():
            with self.subTest(vec=vec["id"]):
                spec = EProcessSpec(vec["null_threshold"], vec["alternative_q"], vec["alpha"])
                res = evaluate_sequence(spec, vec["outcomes"])
                self.assertEqual(res.crossed, vec["expected_crossed"])
                self.assertEqual(res.first_crossing_step, vec["expected_first_crossing_step"])

    def test_exact_boundary_precision_and_betting_equivalence(self) -> None:
        # f(0) = (1-0.2)/(1-0.6) = 2 exact; f(1) = 0.2/0.6 = 1/3 exact.
        spec = EProcessSpec(null_threshold=0.6, alternative_q=0.2, alpha=0.25)
        self.assertAlmostEqual(spec.factor_success, 2.0, places=15)
        self.assertAlmostEqual(spec.factor_failure, 1.0 / 3.0, places=15)
        # Betting equivalence: 1 + lambda*(theta0 - x) == f(x) for x in {0, 1}
        lam = spec.betting_lambda
        self.assertAlmostEqual(1.0 + lam * (0.6 - 0.0), spec.factor_success, places=15)
        self.assertAlmostEqual(1.0 + lam * (0.6 - 1.0), spec.factor_failure, places=15)
        # Conditional expectation at p = theta_0 is exactly 1
        exp_at_null = 0.6 * spec.factor_failure + 0.4 * spec.factor_success
        self.assertAlmostEqual(exp_at_null, 1.0, places=15)
        # Exact rational check: E_2 = 4 == 1/0.25
        self.assertTrue(spec.exact_crossed(successes=2, failures=0))
        self.assertFalse(spec.exact_crossed(successes=1, failures=0))

    def test_log_space_long_horizon_stability(self) -> None:
        # 20,000 successes would overflow float exp() (~824.8), must stay finite in log_e without crash.
        spec = EProcessSpec(null_threshold=0.05, alternative_q=0.01, alpha=0.05)
        res = evaluate_sequence(spec, [0] * 20000)
        self.assertTrue(res.crossed)
        self.assertEqual(res.first_crossing_step, 73)
        self.assertIsNone(res.e_value)  # Safely withheld instead of OverflowError
        self.assertAlmostEqual(res.log_e, 20000 * spec.log_factor_success, places=10)

    def test_fixed_sample_binomial_reference_numbers(self) -> None:
        r100 = fixed_sample_binomial_upper_bound(0, 100, 0.05)
        r298 = fixed_sample_binomial_upper_bound(0, 298, 0.05)
        r299 = fixed_sample_binomial_upper_bound(0, 299, 0.05)
        self.assertTrue(r100["non_sequential_reference_only"])
        self.assertAlmostEqual(r100["upper_bound"], 1.0 - (0.05 ** (1.0 / 100.0)), places=12)
        self.assertGreater(r298["upper_bound"], 0.01)
        self.assertLess(r299["upper_bound"], 0.01)

    def test_parameter_and_outcome_rejection(self) -> None:
        with self.assertRaises(RiskweirMathError):
            EProcessSpec(0.05, 0.05, 0.05)  # q == theta0
        with self.assertRaises(RiskweirMathError):
            EProcessSpec(0.05, 0.06, 0.05)  # q > theta0
        with self.assertRaises(RiskweirMathError):
            EProcessSpec(0.05, 0.01, 0.0)
        with self.assertRaises(RiskweirMathError):
            EProcessSpec(0.05, 0.01, 1.0)
        proc = BernoulliLikelihoodRatioEProcess(EProcessSpec(0.05, 0.01, 0.05))
        with self.assertRaises(RiskweirMathError):
            proc.update(True)  # type: ignore[arg-type]
        with self.assertRaises(RiskweirMathError):
            proc.update(2)

    def test_strict_json_rejects_duplicate_keys_and_nan(self) -> None:
        with self.assertRaises(DuplicateKeyError):
            loads_strict_json('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            loads_strict_json('{"a": NaN}')


class TestLedgerAndCLI(unittest.TestCase):
    def test_three_core_outcomes_and_closed_prosegui_modes(self) -> None:
        # 1. soglia_superata at 73 zero-failure trials
        pol = _sample_policy()
        pol_obj, digest, spec = validate_policy_dict(pol)
        _, lines_pass, cp_pass = _make_ledger(pol, [0] * 73)
        v_pass = evaluate_ledger(pol_obj, digest, spec, lines_pass, checkpoint=cp_pass)
        self.assertEqual(v_pass["verdict"], "soglia_superata")
        self.assertIsNone(v_pass["owner_decision"])
        self.assertEqual(v_pass["action_authority"], "none")
        self.assertEqual(v_pass["stopping"]["first_crossing_step"], 73)
        self.assertTrue(v_pass["checkpoint"]["verified"])

        # 2. prosegui (open, can_continue=True) at 40 trials + 1 unobservable
        _, lines_cont, cp_cont = _make_ledger(pol, [0] * 20 + [None] + [0] * 20)
        v_cont = evaluate_ledger(pol_obj, digest, spec, lines_cont, checkpoint=cp_cont)
        self.assertEqual(v_cont["verdict"], "prosegui")
        self.assertTrue(v_cont["stopping"]["can_continue"])
        self.assertFalse(v_cont["stopping"]["closed"])
        self.assertEqual(v_cont["ledger"]["admissible_trials"], 40)
        self.assertEqual(v_cont["ledger"]["unobservable_trials"], 1)

        # 3. prosegui closed by max_trials_reached
        pol_small = _sample_policy(max_trials=10)
        p_s, d_s, sp_s = validate_policy_dict(pol_small)
        _, lines_max, cp_max = _make_ledger(pol_small, [0] * 10)
        v_max = evaluate_ledger(p_s, d_s, sp_s, lines_max, checkpoint=cp_max)
        self.assertEqual(v_max["verdict"], "prosegui")
        self.assertFalse(v_max["stopping"]["can_continue"])
        self.assertTrue(v_max["stopping"]["closed"])
        self.assertEqual(v_max["stopping"]["stop_reason"], "max_trials_reached")

        # 4. prosegui closed by futility_bound_reached (4 failures => log_e = 4 * log(0.2) = -6.437 < -6.0)
        _, lines_fut, cp_fut = _make_ledger(pol, [1, 1, 1, 1])
        v_fut = evaluate_ledger(pol_obj, digest, spec, lines_fut, checkpoint=cp_fut)
        self.assertEqual(v_fut["verdict"], "prosegui")
        self.assertTrue(v_fut["stopping"]["closed"])
        self.assertEqual(v_fut["stopping"]["stop_reason"], "futility_bound_reached")

        # 5. empty ledger is valid prosegui
        v_empty = evaluate_ledger(pol_obj, digest, spec, [])
        self.assertEqual(v_empty["verdict"], "prosegui")
        self.assertTrue(v_empty["stopping"]["can_continue"])
        self.assertEqual(v_empty["ledger"]["admissible_trials"], 0)

    def test_negative_integrity_and_assumption_failures(self) -> None:
        pol = _sample_policy(allow_entries_after_crossing=False)
        pol_obj, digest, spec = validate_policy_dict(pol)

        # Entries after crossing disallowed when allow_entries_after_crossing=False
        _, lines_over, cp_over = _make_ledger(pol, [0] * 74)
        v_over = evaluate_ledger(pol_obj, digest, spec, lines_over, checkpoint=cp_over)
        self.assertEqual(v_over["verdict"], "incomparabile")
        self.assertIn("entries_after_crossing_disallowed", [d["code"] for d in v_over["diagnostics"]])

        # Tampered hash chain
        _, lines_ok, cp_ok = _make_ledger(pol, [0] * 73)
        tampered = [lines_ok[0].replace('"seed":1001', '"seed":9999'), *lines_ok[1:]]
        v_tam = evaluate_ledger(pol_obj, digest, spec, tampered, checkpoint=cp_ok)
        self.assertEqual(v_tam["verdict"], "incomparabile")
        self.assertFalse(v_tam["ledger"]["chain_valid"])
        self.assertIsNone(v_tam["statistics"])

        # Truncated ledger detected by checkpoint
        v_trunc = evaluate_ledger(pol_obj, digest, spec, lines_ok[:70], checkpoint=cp_ok)
        self.assertEqual(v_trunc["verdict"], "incomparabile")
        self.assertIn("checkpoint_truncated_ledger", [d["code"] for d in v_trunc["diagnostics"]])

        # Incompatible policy digest
        pol2 = _sample_policy()
        pol2["null_threshold"] = 0.04
        p2_obj, d2, sp2 = validate_policy_dict(pol2)
        v_pol_mismatch = evaluate_ledger(p2_obj, d2, sp2, lines_ok)
        self.assertEqual(v_pol_mismatch["verdict"], "incomparabile")
        self.assertIn("policy_digest_mismatch", [d["code"] for d in v_pol_mismatch["diagnostics"]])

        # Deterministic seed schedule mismatch
        pol_sched = _sample_policy(seed_policy="deterministic_schedule", expected_seeds=[10, 20, 30])
        ps_obj, ds, sps = validate_policy_dict(pol_sched)
        _, lines_sched, _ = _make_ledger(
            pol_sched,
            [0, 0, 0],
            mutate=lambda seq, e: e.__setitem__("seed", [10, 99, 30][seq - 1]),
        )
        v_sched = evaluate_ledger(ps_obj, ds, sps, lines_sched)
        self.assertEqual(v_sched["verdict"], "incomparabile")
        self.assertIn("seed_schedule_mismatch", [d["code"] for d in v_sched["diagnostics"]])

        # Policy validation rejects missing authorized_attestors when require_attested_protocol=True
        bad_pol = _sample_policy()
        bad_pol["assumptions"]["authorized_attestors"] = []
        with self.assertRaises(PolicyError):
            validate_policy_dict(bad_pol)

    def test_cli_end_to_end_ingest_adapters_events_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pol = _sample_policy(max_trials=200)
            pol_path = tmp_dir / "eval-policy.json"
            pol_path.write_text(json.dumps(pol, indent=2), encoding="utf-8")

            lin_path = tmp_dir / "lineage.json"
            lin_path.write_text(json.dumps(_lineage_from_policy(pol)), encoding="utf-8")

            ledger_path = tmp_dir / "eval-runs.jsonl"

            # 1. validate-policy
            r_val = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "validate-policy", "--policy", str(pol_path), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_val.returncode, 0, r_val.stderr)
            val_doc = json.loads(r_val.stdout)
            self.assertTrue(val_doc["valid"])
            self.assertEqual(val_doc["e_process"]["min_zero_failure_trials"], 73)

            # 2. Ingest via neutral (30 successes)
            neutral_in = tmp_dir / "neutral.jsonl"
            neutral_rows = [
                json.dumps(
                    {
                        "attempt_id": f"n-{i}",
                        "unit_id": f"u-n-{i}",
                        "seed": i,
                        "outcome": 0,
                    }
                )
                for i in range(1, 31)
            ]
            neutral_in.write_text("\n".join(neutral_rows) + "\n", encoding="utf-8")
            r_in1 = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--input", str(neutral_in), "--adapter", "neutral",
                    "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                    "--recorded-at", "2026-12-11T00:00:00Z",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_in1.returncode, 0, r_in1.stderr)
            prefix_bytes = ledger_path.read_bytes()

            # 3. Ingest via promptfoo (20 successes) — verify existing bytes untouched (append-only!)
            pf_in = tmp_dir / "promptfoo.json"
            pf_in.write_text(
                json.dumps(
                    {
                        "results": {
                            "results": [
                                {"id": f"pf-b1-{i}", "testIdx": i - 1, "seed": 100 + i, "success": True}
                                for i in range(1, 21)
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            r_in2 = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--input", str(pf_in), "--adapter", "promptfoo",
                    "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                    "--recorded-at", "2026-12-11T00:05:00Z",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_in2.returncode, 0, r_in2.stderr)
            self.assertTrue(ledger_path.read_bytes().startswith(prefix_bytes))

            # 4. Ingest via inspect (13 successes) — matches pinned scorer_id "scorer-a"
            ins_in = tmp_dir / "inspect.json"
            ins_in.write_text(
                json.dumps(
                    {
                        "samples": [
                            {
                                "id": f"u-ins-{i}",
                                "epoch": 1,
                                "seed": 200 + i,
                                "scores": {"other-scorer": {"value": "I"}, "scorer-a": {"value": "C"}},
                            }
                            for i in range(1, 14)
                        ]
                    }
                ),
                encoding="utf-8",
            )
            r_in3 = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--input", str(ins_in), "--adapter", "inspect",
                    "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                    "--recorded-at", "2026-12-11T00:10:00Z",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_in3.returncode, 0, r_in3.stderr)

            # 5. Ingest via pytest (10 successes) -> total 73 successes -> crosses!
            pyt_in = tmp_dir / "pytest.json"
            pyt_in.write_text(
                json.dumps(
                    {
                        "tests": [
                            {"nodeid": f"tests/test_eval.py::test_case_{i}", "seed": 300 + i, "outcome": "passed"}
                            for i in range(1, 11)
                        ]
                    }
                ),
                encoding="utf-8",
            )
            r_in4 = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--input", str(pyt_in), "--adapter", "pytest",
                    "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                    "--recorded-at", "2026-12-11T00:15:00Z",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_in4.returncode, 0, r_in4.stderr)

            # 6. Emit checkpoint
            r_cp = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "checkpoint", "--policy", str(pol_path), "--ledger", str(ledger_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_cp.returncode, 0, r_cp.stderr)
            cp_path = tmp_dir / "checkpoint.json"
            cp_path.write_text(r_cp.stdout, encoding="utf-8")

            # 7. Evaluate deterministically in all formats, verify zero file writes by evaluate
            before_files = sorted(p.name for p in tmp_dir.iterdir())
            for fmt in ("brief", "md", "json", "both"):
                run1 = subprocess.run(
                    [
                        sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                        "--policy", str(pol_path), "--ledger", str(ledger_path),
                        "--checkpoint", str(cp_path), "--format", fmt,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                run2 = subprocess.run(
                    [
                        sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                        "--policy", str(pol_path), "--ledger", str(ledger_path),
                        "--checkpoint", str(cp_path), "--format", fmt,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(run1.returncode, EXIT_SOGLIA_SUPERATA)
                self.assertEqual(run1.stdout, run2.stdout)
                if fmt == "brief":
                    self.assertLessEqual(len(run1.stdout.encode("utf-8")), 1200)
                if fmt == "json":
                    v = json.loads(run1.stdout)
                    self.assertEqual(v["verdict"], "soglia_superata")
                    self.assertEqual(v["stopping"]["first_crossing_step"], 73)
            self.assertEqual(before_files, sorted(p.name for p in tmp_dir.iterdir()))
            self.assertFalse((tmp_dir / ".drift").exists())

            # 8. Fail-closed ingest without lineage-file on promptfoo
            r_fail_ing = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(tmp_dir / "other.jsonl"),
                    "--input", str(pf_in), "--adapter", "promptfoo",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_fail_ing.returncode, EXIT_TOOL_ERROR)

            # 9. Retroactive invalidation appended after crossing -> turns verdict into incomparabile!
            r_inv = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "record-event",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--type", "invalidation", "--target-sequence", "1", "--target-attempt-id", "n-1",
                    "--reason", "contaminated prompt cache discovered post-hoc",
                    "--recorded-at", "2026-12-11T01:00:00Z",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_inv.returncode, 0, r_inv.stderr)
            r_after_inv = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                    "--policy", str(pol_path), "--ledger", str(ledger_path), "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_after_inv.returncode, EXIT_INCOMPARABILE)
            v_inv = json.loads(r_after_inv.stdout)
            self.assertEqual(v_inv["verdict"], "incomparabile")
            self.assertIsNone(v_inv["statistics"])

            # 10. Explicit administrative stop on a fresh ledger -> prosegui closed, then refuse further ingest
            stop_ledger = tmp_dir / "stopped.jsonl"
            r_s1 = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(stop_ledger),
                    "--input", str(neutral_in), "--adapter", "neutral",
                    "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                    "--recorded-at", "2026-12-11T00:00:00Z",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_s1.returncode, 0)
            r_stop = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "record-event",
                    "--policy", str(pol_path), "--ledger", str(stop_ledger),
                    "--type", "stop", "--stop-kind", "administrative_stop",
                    "--reason", "eval budget closed for sprint",
                    "--recorded-at", "2026-12-11T00:30:00Z",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_stop.returncode, 0)
            r_eval_stop = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                    "--policy", str(pol_path), "--ledger", str(stop_ledger), "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_eval_stop.returncode, EXIT_PROSEGUI)
            v_stop = json.loads(r_eval_stop.stdout)
            self.assertEqual(v_stop["verdict"], "prosegui")
            self.assertFalse(v_stop["stopping"]["can_continue"])
            self.assertEqual(v_stop["stopping"]["stop_reason"], "administrative_stop")

            # Refuses appending after administrative_stop
            r_post_stop = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(stop_ledger),
                    "--input", str(pf_in), "--adapter", "promptfoo",
                    "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_post_stop.returncode, EXIT_INCOMPARABILE)

    def test_standalone_examples_and_skill_routing(self) -> None:
        ex_dir = REPO_ROOT / "examples" / "standalone-alpha"
        pol = ex_dir / "eval-policy.json"
        self.assertFalse((REPO_ROOT / ".drift").exists())

        cases = [
            ("runs-soglia-superata.jsonl", "checkpoint-soglia-superata.json", EXIT_SOGLIA_SUPERATA, "soglia_superata"),
            ("runs-prosegui.jsonl", "checkpoint-prosegui.json", EXIT_PROSEGUI, "prosegui"),
            ("runs-incomparabile-prompt-drift.jsonl", None, EXIT_INCOMPARABILE, "incomparabile"),
        ]
        for ledger_name, cp_name, exp_rc, exp_verdict in cases:
            with self.subTest(fixture=ledger_name):
                cmd = [
                    str(SCRIPTS_DIR / "riskweir"), "evaluate",
                    "--policy", str(pol),
                    "--ledger", str(ex_dir / ledger_name),
                    "--json",
                ]
                if cp_name is not None:
                    cmd.extend(["--checkpoint", str(ex_dir / cp_name)])
                r = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, exp_rc, r.stderr)
                doc = json.loads(r.stdout)
                self.assertEqual(doc["verdict"], exp_verdict)
                self.assertIsNone(doc["owner_decision"])
                self.assertEqual(doc["action_authority"], "none")

        # Validate SKILL.md frontmatter and anti-trigger coverage
        skill_path = REPO_ROOT / "skills" / "riskweir" / "SKILL.md"
        if not skill_path.is_file():
            skill_path = REPO_ROOT / "SKILL.md"
        skill_text = skill_path.read_text(encoding="utf-8")
        self.assertTrue(skill_text.startswith("---\nname: riskweir\n"))
        for token in (
            "soglia_superata",
            "prosegui",
            "incomparabile",
            "DRIFT",
            "Countergreen",
            "Assertide",
            "Keelpin",
            "Tarebeam",
            "owner_decision: null",
            "21 · QUORUM",
        ):
            self.assertIn(token, skill_text)

    def test_p1_1_futility_irreversible_and_stop_after_crossing_rejected(self) -> None:
        # 4 failures => log_e = 4 * log(0.2) = -6.4378 <= -6.0 (futility stop at seq 4).
        # Following with 250 successes would push raw E_254 >> 20, yet MUST fail closed as incomparabile!
        pol = _sample_policy(max_trials=500, futility_min_log_e=-6.0)
        pol_obj, digest, spec = validate_policy_dict(pol)
        _, lines_resurrect, cp_res = _make_ledger(pol, [1, 1, 1, 1] + [0] * 250)
        v_res = evaluate_ledger(pol_obj, digest, spec, lines_resurrect, checkpoint=cp_res)
        self.assertEqual(v_res["verdict"], "incomparabile")
        self.assertIsNone(v_res["statistics"])
        self.assertIn("entries_after_futility_stop", [d["code"] for d in v_res["diagnostics"]])

        # A stop entry appended after crossing must NOT be silently ignored -> incomparabile (stop_after_crossing)
        _, lines_73, _ = _make_ledger(pol, [0] * 73)
        last_hash = json.loads(lines_73[-1])["entry_hash"]
        stop_entry = {
            "schema_version": "riskweir.run/1",
            "entry_type": "stop",
            "family_id": pol_obj["family_id"],
            "policy_digest": digest,
            "sequence": 74,
            "recorded_at": "2026-12-11T01:00:00Z",
            "prev_hash": last_hash,
            "stop_kind": "administrative_stop",
            "stop_reason": "late stop after crossing",
        }
        stop_entry["entry_hash"] = compute_entry_hash(stop_entry)
        v_stop_after = evaluate_ledger(
            pol_obj, digest, spec, [*lines_73, canonical_json_bytes(stop_entry).decode("utf-8")]
        )
        self.assertEqual(v_stop_after["verdict"], "incomparabile")
        self.assertIn("stop_after_crossing", [d["code"] for d in v_stop_after["diagnostics"]])

    def test_p1_2_revocation_checkpoint_blocks_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pol = _sample_policy()
            pol_path = tmp_dir / "eval-policy.json"
            pol_path.write_text(json.dumps(pol), encoding="utf-8")
            _, lines_73, _ = _make_ledger(pol, [0] * 73)
            ledger_path = tmp_dir / "eval-runs.jsonl"
            ledger_path.write_text("\n".join(lines_73) + "\n", encoding="utf-8")

            # Emit C73 while soglia_superata
            r_c73 = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "checkpoint", "--policy", str(pol_path), "--ledger", str(ledger_path)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_c73.returncode, 0, r_c73.stderr)

            # Append seq 74 invalidation
            r_inv = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "record-event",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--type", "invalidation", "--target-sequence", "1", "--target-attempt-id", "att-0001",
                    "--reason", "leakage discovered post-crossing", "--recorded-at", "2026-12-11T02:00:00Z",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_inv.returncode, 0, r_inv.stderr)

            # Checkpoint at seq 74 MUST succeed because chain_valid is True!
            r_c74 = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "checkpoint", "--policy", str(pol_path), "--ledger", str(ledger_path)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_c74.returncode, 0, r_c74.stderr)
            c74_path = tmp_dir / "c74.json"
            c74_path.write_text(r_c74.stdout, encoding="utf-8")
            self.assertEqual(json.loads(r_c74.stdout)["sequence"], 74)

            # Attempt rollback: truncate row 74 back to 1..73 and evaluate against anchored C74 -> BLOCKED!
            trunc_path = tmp_dir / "truncated.jsonl"
            trunc_path.write_text("\n".join(lines_73) + "\n", encoding="utf-8")
            r_rb = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                    "--policy", str(pol_path), "--ledger", str(trunc_path),
                    "--checkpoint", str(c74_path), "--require-checkpoint", "--json",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_rb.returncode, EXIT_INCOMPARABILE)
            v_rb = json.loads(r_rb.stdout)
            self.assertEqual(v_rb["verdict"], "incomparabile")
            self.assertIn("checkpoint_truncated_ledger", [d["code"] for d in v_rb["diagnostics"]])

            # Corrupted hash chain STILL cannot emit checkpoint
            tampered_path = tmp_dir / "tampered.jsonl"
            tampered_path.write_text(lines_73[0].replace('"seed":1001', '"seed":9999') + "\n", encoding="utf-8")
            r_bad_cp = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "checkpoint", "--policy", str(pol_path), "--ledger", str(tampered_path)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_bad_cp.returncode, EXIT_INCOMPARABILE)

    def test_p1_3_multi_batch_adapters_no_fabricated_seeds_and_scorer_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pol = _sample_policy()
            pol_path = tmp_dir / "eval-policy.json"
            pol_path.write_text(json.dumps(pol), encoding="utf-8")
            lin_path = tmp_dir / "lineage.json"
            lin_path.write_text(json.dumps(_lineage_from_policy(pol)), encoding="utf-8")
            ledger_path = tmp_dir / "ledger.jsonl"

            # Missing seed MUST fail closed (exit 3) on promptfoo, inspect, pytest
            for adapter, payload in (
                ("promptfoo", {"results": {"results": [{"id": "pf-1", "testIdx": 0, "success": True}]}}),
                ("inspect", {"samples": [{"id": "s-1", "scores": {"scorer-a": {"value": "C"}}}]}),
                ("pytest", {"tests": [{"nodeid": "test_a.py::test_1", "outcome": "passed"}]}),
            ):
                p_in = tmp_dir / f"no_seed_{adapter}.json"
                p_in.write_text(json.dumps(payload), encoding="utf-8")
                r = subprocess.run(
                    [
                        sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                        "--policy", str(pol_path), "--ledger", str(ledger_path),
                        "--input", str(p_in), "--adapter", adapter,
                        "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, EXIT_TOOL_ERROR, f"{adapter} must fail closed on missing seed")

            # Inspect AI with wrong scorer key MUST fail closed (exit 3)
            bad_ins = tmp_dir / "wrong_scorer.json"
            bad_ins.write_text(
                json.dumps({"samples": [{"id": "s-1", "seed": 1, "scores": {"wrong-scorer": {"value": "C"}}}]}),
                encoding="utf-8",
            )
            r_ws = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--input", str(bad_ins), "--adapter", "inspect",
                    "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_ws.returncode, EXIT_TOOL_ERROR)

    def test_policy_pinned_allowed_source_adapters_admits_declared_and_rejects_unlisted(self) -> None:
        pol = _sample_policy()
        pol["allowed_source_adapters"] = ["neutral", "tarebeam", "deepeval"]
        pol_obj, digest, spec = validate_policy_dict(pol)

        # Build a valid single-trial ledger whose source_adapter is "tarebeam" (admitted by policy).
        _, lines_ok, cp_ok = _make_ledger(pol, [0])
        entry = json.loads(lines_ok[0])
        entry["source_adapter"] = "tarebeam"
        entry["entry_hash"] = compute_entry_hash({k: v for k, v in entry.items() if k != "entry_hash"})
        ver_ok = evaluate_ledger(pol_obj, digest, spec, [json.dumps(entry, sort_keys=True)])
        self.assertEqual(ver_ok["verdict"], "prosegui")
        self.assertEqual([d for d in ver_ok["diagnostics"] if d["code"] == "invalid_source_adapter"], [])

        # Unlisted adapter fails closed as incomparabile.
        entry_bad = dict(entry, source_adapter="unregistered_runner")
        entry_bad["entry_hash"] = compute_entry_hash({k: v for k, v in entry_bad.items() if k != "entry_hash"})
        ver_bad = evaluate_ledger(pol_obj, digest, spec, [json.dumps(entry_bad, sort_keys=True)])
        self.assertEqual(ver_bad["verdict"], "incomparabile")
        self.assertIn("invalid_source_adapter", [d["code"] for d in ver_bad["diagnostics"]])

        # Invalid uppercase/empty policy adapter names are rejected fail-closed.
        bad_pol = _sample_policy()
        bad_pol["allowed_source_adapters"] = ["InvalidCaps"]
        with self.assertRaises(PolicyError):
            validate_policy_dict(bad_pol)

            # 2 consecutive real batches per adapter -> 0 collisions!
            for batch in (1, 2):
                pf_b = tmp_dir / f"pf_b{batch}.json"
                pf_b.write_text(
                    json.dumps(
                        {
                            "results": {
                                "results": [
                                    {
                                        "id": f"pf-b{batch}-row{i}",
                                        "testIdx": i,  # resets to 0 on batch 2, must NOT collide!
                                        "testCase": {"metadata": {"seed": batch * 1000 + i}},
                                        "success": True,
                                    }
                                    for i in range(3)
                                ]
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                r = subprocess.run(
                    [
                        sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                        "--policy", str(pol_path), "--ledger", str(ledger_path),
                        "--input", str(pf_b), "--adapter", "promptfoo",
                        "--batch-id", f"b{batch}",
                        "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                        "--recorded-at", "2026-12-11T00:00:00Z",
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 0, r.stderr)

            r_ev = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate", "--policy", str(pol_path), "--ledger", str(ledger_path), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_ev.returncode, EXIT_PROSEGUI)
            self.assertEqual(json.loads(r_ev.stdout)["ledger"]["admissible_trials"], 6)

    def test_p1_4_transactional_ingest_dry_run_and_parallel_flock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pol = _sample_policy()
            pol_path = tmp_dir / "eval-policy.json"
            pol_path.write_text(json.dumps(pol), encoding="utf-8")
            lin_path = tmp_dir / "lineage.json"
            lin_path.write_text(json.dumps(_lineage_from_policy(pol)), encoding="utf-8")
            bad_lin = dict(_lineage_from_policy(pol))
            bad_lin["prompt_digest"] = "sha256:" + ("f" * 64)
            bad_lin_path = tmp_dir / "bad_lineage.json"
            bad_lin_path.write_text(json.dumps(bad_lin), encoding="utf-8")
            ledger_path = tmp_dir / "ledger.jsonl"

            # Dry-run on non-existent ledger creates zero files
            batch_ok = tmp_dir / "ok.jsonl"
            batch_ok.write_text(
                "\n".join(json.dumps({"attempt_id": f"a-{i}", "unit_id": f"u-{i}", "seed": i, "outcome": 0}) for i in range(1, 6)) + "\n",
                encoding="utf-8",
            )
            r_dry = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--input", str(batch_ok), "--lineage-file", str(lin_path),
                    "--attested-by", "ci-runner", "--dry-run",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
            self.assertFalse(ledger_path.exists())

            # Poison batch with wrong lineage MUST be rejected BEFORE writing!
            r_bad = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--input", str(batch_ok), "--lineage-file", str(bad_lin_path),
                    "--attested-by", "ci-runner",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_bad.returncode, EXIT_INCOMPARABILE)
            self.assertEqual(ledger_path.read_text(encoding="utf-8"), "")

            # Real 4-worker parallel concurrency test via flock
            procs = []
            for w in range(4):
                w_in = tmp_dir / f"worker_{w}.jsonl"
                w_in.write_text(
                    "\n".join(
                        json.dumps(
                            {
                                "attempt_id": f"w{w}-att-{i}",
                                "unit_id": f"w{w}-unit-{i}",
                                "seed": w * 100 + i,
                                "outcome": 0,
                            }
                        )
                        for i in range(1, 11)
                    )
                    + "\n",
                    encoding="utf-8",
                )
                procs.append(
                    subprocess.Popen(
                        [
                            sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                            "--policy", str(pol_path), "--ledger", str(ledger_path),
                            "--input", str(w_in), "--lineage-file", str(lin_path),
                            "--attested-by", "ci-runner", "--recorded-at", "2026-12-11T00:00:00Z",
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                )
            for p in procs:
                out, err = p.communicate(timeout=30)
                self.assertEqual(p.returncode, 0, f"concurrent worker failed: {err}")

            r_ev = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate", "--policy", str(pol_path), "--ledger", str(ledger_path), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_ev.returncode, EXIT_PROSEGUI)
            v = json.loads(r_ev.stdout)
            self.assertTrue(v["ledger"]["chain_valid"])
            self.assertEqual(v["ledger"]["admissible_trials"], 40)

            # record-event invalidation with bogus target MUST be rejected before writing
            before_bytes = ledger_path.read_bytes()
            r_bogus = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "record-event",
                    "--policy", str(pol_path), "--ledger", str(ledger_path),
                    "--type", "invalidation", "--target-sequence", "999", "--target-attempt-id", "nope",
                    "--reason", "bogus target",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_bogus.returncode, EXIT_TOOL_ERROR)
            self.assertEqual(ledger_path.read_bytes(), before_bytes)

    def test_p1_5_unobservable_rate_no_early_deadlock_but_enforced_at_crossing(self) -> None:
        pol = _sample_policy(max_trials=500)
        pol["stop_rules"]["max_unobservable_count"] = 10
        pol["stop_rules"]["max_unobservable_rate"] = 0.05
        pol_obj, digest, spec = validate_policy_dict(pol)

        # Early batch: 9 successes + 1 timeout (rate=10% > 5%, but recoverable) => prosegui (NOT deadlocked!)
        _, lines_early, _ = _make_ledger(pol, [0] * 9 + [None])
        v_early = evaluate_ledger(pol_obj, digest, spec, lines_early)
        self.assertEqual(v_early["verdict"], "prosegui")
        self.assertTrue(v_early["stopping"]["can_continue"])
        self.assertIn("unobservable_rate_above_bound_recoverable", [d["code"] for d in v_early["diagnostics"]])

        # After 73 total successes + 1 timeout (rate=1/74=1.35% <= 5%) => soglia_superata!
        _, lines_rec, _ = _make_ledger(pol, [None] + [0] * 73)
        v_rec = evaluate_ledger(pol_obj, digest, spec, lines_rec)
        self.assertEqual(v_rec["verdict"], "soglia_superata")

        # At crossing with 5 timeouts + 73 successes (5/78=6.41% > 5%) => BLOCKED as incomparabile!
        _, lines_bad_cross, _ = _make_ledger(pol, [None] * 5 + [0] * 73)
        v_bc = evaluate_ledger(pol_obj, digest, spec, lines_bad_cross)
        self.assertEqual(v_bc["verdict"], "incomparabile")
        self.assertIn("unobservable_rate_exceeded", [d["code"] for d in v_bc["diagnostics"]])

        # Provably unrecoverable within max_trials=20 (2/(20+2) = 9.09% > 5%) => immediate incomparabile!
        pol_tiny = _sample_policy(max_trials=20)
        pol_tiny["stop_rules"]["max_unobservable_count"] = 5
        pol_tiny["stop_rules"]["max_unobservable_rate"] = 0.05
        pt_obj, dt, spt = validate_policy_dict(pol_tiny)
        _, lines_unrec, _ = _make_ledger(pol_tiny, [None, None, 0, 0])
        v_unrec = evaluate_ledger(pt_obj, dt, spt, lines_unrec)
        self.assertEqual(v_unrec["verdict"], "incomparabile")
        self.assertIn("unobservable_rate_exceeded", [d["code"] for d in v_unrec["diagnostics"]])

    def test_cli_metadata_paths_do_not_load_engine(self) -> None:
        for args, expected in (
            (["--help"], "usage: riskweir"),
            (["--version"], "riskweir "),
            (["-h"], "usage: riskweir"),
            (["evaluate", "--help"], "usage: riskweir evaluate"),
        ):
            with self.subTest(args=args):
                result = subprocess.run(
                    [sys.executable, "-B", "-X", "importtime", str(SCRIPTS_DIR / "riskweir.py"), *args],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.startswith(expected))
                imported = {line.rsplit("|", 1)[-1].strip() for line in result.stderr.splitlines()}
                self.assertFalse(imported & {"riskweir_core", "eprocess", "fcntl", "hashlib", "json"})

    def test_p1_6_and_p2_argparse_exit3_p_star_require_cp_verify_and_strict_validation(self) -> None:
        # Argparse errors MUST exit 3 (never 2 = incomparabile)
        r_bad_flag = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "--not-a-flag"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_bad_flag.returncode, EXIT_TOOL_ERROR)

        r_missing_arg = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate", "--policy", "x.json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_missing_arg.returncode, EXIT_TOOL_ERROR)

        # --version exits 0
        r_ver = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "--version"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_ver.returncode, 0)
        self.assertIn("riskweir ", r_ver.stdout)

        # p* zero-drift break-even check (~2.50% for theta0=0.05, q=0.01)
        spec = EProcessSpec(0.05, 0.01, 0.05)
        self.assertAlmostEqual(spec.zero_drift_failure_rate, 0.0249854, places=5)

        # Strict schema rejections: mutable digest, expected_seeds=null, invalid calendar timestamp
        bad_digest_pol = _sample_policy()
        bad_digest_pol["lineage_pin"]["model_digest"] = "latest"
        with self.assertRaises(PolicyError):
            validate_policy_dict(bad_digest_pol)

        bad_seeds_pol = _sample_policy()
        bad_seeds_pol["lineage_pin"]["sampling_plan"]["expected_seeds"] = None
        with self.assertRaises(PolicyError):
            validate_policy_dict(bad_seeds_pol)

        pol = _sample_policy()
        pol_obj, digest, sp = validate_policy_dict(pol)
        _, lines_bad_ts, _ = _make_ledger(
            pol, [0], mutate=lambda seq, e: e.__setitem__("recorded_at", "2026-99-99T99:99:99Z")
        )
        v_ts = evaluate_ledger(pol_obj, digest, sp, lines_bad_ts)
        self.assertEqual(v_ts["verdict"], "incomparabile")
        self.assertIn("invalid_timestamp", [d["code"] for d in v_ts["diagnostics"]])

        # --require-checkpoint and verify subcommand
        ex = REPO_ROOT / "examples" / "standalone-alpha"
        r_req_cp = subprocess.run(
            [
                sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                "--policy", str(ex / "eval-policy.json"),
                "--ledger", str(ex / "runs-soglia-superata.jsonl"),
                "--require-checkpoint", "--json",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_req_cp.returncode, EXIT_INCOMPARABILE)
        self.assertIn("checkpoint_required_missing", [d["code"] for d in json.loads(r_req_cp.stdout)["diagnostics"]])

        with tempfile.TemporaryDirectory() as tmp:
            v_file = Path(tmp) / "verdict.json"
            r_good = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                    "--policy", str(ex / "eval-policy.json"),
                    "--ledger", str(ex / "runs-soglia-superata.jsonl"),
                    "--checkpoint", str(ex / "checkpoint-soglia-superata.json"),
                    "--require-checkpoint", "--json",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_good.returncode, 0)
            v_file.write_text(r_good.stdout, encoding="utf-8")

            r_verify_ok = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "verify",
                    "--verdict", str(v_file),
                    "--policy", str(ex / "eval-policy.json"),
                    "--ledger", str(ex / "runs-soglia-superata.jsonl"),
                    "--checkpoint", str(ex / "checkpoint-soglia-superata.json"),
                    "--require-checkpoint", "--json",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_verify_ok.returncode, 0, r_verify_ok.stderr)
            self.assertTrue(json.loads(r_verify_ok.stdout)["verified"])

            # Tamper verdict -> verify MUST detect and exit 2
            tampered_v = json.loads(r_good.stdout)
            tampered_v["verdict"] = "prosegui"
            v_file.write_text(json.dumps(tampered_v), encoding="utf-8")
            r_verify_bad = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "verify",
                    "--verdict", str(v_file),
                    "--policy", str(ex / "eval-policy.json"),
                    "--ledger", str(ex / "runs-soglia-superata.jsonl"),
                    "--checkpoint", str(ex / "checkpoint-soglia-superata.json"),
                    "--require-checkpoint", "--json",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_verify_bad.returncode, EXIT_INCOMPARABILE)
            v_bad_res = json.loads(r_verify_bad.stdout)
            self.assertFalse(v_bad_res["verified"])
            self.assertIn("verdict", v_bad_res["mismatched_fields"])

    def test_editions_doctor_rw_e004_and_non_escalation(self) -> None:
        import os

        # A Free ceiling denies all commercial commands even with plugins installed.
        for override in ("free", "invalid-edition"):
            env = dict(os.environ) | {"RISKWEIR_EDITION": override}
            r_doc = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "doctor", "--json"],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(r_doc.returncode, 0, r_doc.stderr)
            doc = json.loads(r_doc.stdout)
            self.assertEqual(doc["edition"], "free")
            self.assertFalse(doc["standalone"]["requires_drift"])
            self.assertIn("evaluate", doc["capabilities"])
            self.assertIn("export-evidence", doc["capabilities"])
            self.assertIn("verify-evidence", doc["capabilities"])
            self.assertNotIn("quorum", doc["capabilities"])
            self.assertNotIn("export-evidence-signed", doc["capabilities"])
            self.assertNotIn("sign-policy", doc["capabilities"])

        # Every Pro and Enterprise-only command (plus Enterprise signing/custody flags on evidence)
        # fails closed with RW-E004 (exit 2)
        env_free = dict(os.environ) | {"RISKWEIR_EDITION": "free"}
        for argv in (
            ["batch", "--manifest", "m.json"],
            ["power-plan", "--policy", "p.json"],
            ["quorum", "--scenario", "s.json"],
            ["paired", "--input", "p.json"],
            ["export-evidence", "--verdict", "v.json", "--policy", "p.json", "--ssh-key", "k"],
            ["export-evidence", "--verdict", "v.json", "--policy", "p.json", "--custody-record", "c.json"],
            ["verify-evidence", "--receipt", "r.json", "--signature", "r.sig"],
            ["verify-evidence", "--receipt", "r.json", "--custody-record", "c.json"],
            ["sign-policy", "--policy", "p.json"],
            ["head-cas", "--registry", "r.json"],
        ):
            r = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), *argv],
                capture_output=True, text=True, check=False, env=env_free,
            )
            self.assertEqual(r.returncode, 2, f"{argv} must exit 2 (RW-E004)")
            self.assertTrue(r.stderr.startswith("RW-E004:"), r.stderr)

    def test_p0_observation_policy_adapter_alignment_and_origin_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # 70 successes, 3 timeouts, 3 successes = 76 total
            for mode, exp_rc, exp_verdict, exp_adm, exp_unobs, exp_to_fail, exp_to_unobs in (
                ("failure", EXIT_PROSEGUI, "prosegui", 76, 0, 3, 0),
                ("unobservable", EXIT_SOGLIA_SUPERATA, "soglia_superata", 73, 3, 0, 3),
            ):
                pol = _sample_policy(max_trials=500)
                pol["stop_rules"]["max_unobservable_count"] = 3
                pol["stop_rules"]["max_unobservable_rate"] = 0.05
                pol["observation_policy"] = {
                    "claim_scope": "all_attempted_units" if mode == "failure" else "evaluable_responses_only",
                    "on_timeout": mode,
                    "on_runner_error": mode,
                    "on_scorer_error": "unobservable",
                    "model_failure_is_outcome_failure": True,
                }
                pol_path = tmp_dir / f"pol_{mode}.json"
                pol_path.write_text(json.dumps(pol), encoding="utf-8")
                lin_path = tmp_dir / f"lin_{mode}.json"
                lin_path.write_text(json.dumps(_lineage_from_policy(pol)), encoding="utf-8")

                # Build equivalent inputs for all 4 adapters
                neutral_rows = []
                pf_rows = []
                ins_rows = []
                pyt_rows = []
                for i in range(1, 77):
                    is_to = 71 <= i <= 73
                    neutral_rows.append(json.dumps({
                        "attempt_id": f"a-{i}", "unit_id": f"u-{i}", "seed": i,
                        "outcome": None if is_to else 0,
                        "unobservable_reason": "request timeout" if is_to else None,
                    }))
                    pf_rows.append({
                        "id": f"u-{i}", "seed": i,
                        "success": False if is_to else True,
                        **({"error": "API request timeout"} if is_to else {}),
                    })
                    ins_rows.append({
                        "id": f"u-{i}", "seed": i,
                        **({"error": "sandbox timeout"} if is_to else {"scores": {"scorer-a": {"value": "C"}}}),
                    })
                    pyt_rows.append({
                        "nodeid": f"test_suite.py::u-{i}", "unit_id": f"u-{i}", "seed": i,
                        "outcome": "error" if is_to else "passed",
                        **({"longrepr": "TimeoutError: exceeded limit"} if is_to else {}),
                    })

                inputs = (
                    ("neutral", tmp_dir / f"n_{mode}.jsonl", "\n".join(neutral_rows) + "\n"),
                    ("promptfoo", tmp_dir / f"pf_{mode}.json", json.dumps({"results": {"results": pf_rows}})),
                    ("inspect", tmp_dir / f"ins_{mode}.json", json.dumps({"samples": ins_rows})),
                    ("pytest", tmp_dir / f"pyt_{mode}.json", json.dumps({"tests": pyt_rows})),
                )
                for adapter, in_path, content in inputs:
                    with self.subTest(mode=mode, adapter=adapter):
                        in_path.write_text(content, encoding="utf-8")
                        led_path = tmp_dir / f"led_{mode}_{adapter}.jsonl"
                        r_ing = subprocess.run(
                            [
                                sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                                "--policy", str(pol_path), "--ledger", str(led_path),
                                "--input", str(in_path), "--adapter", adapter,
                                "--lineage-file", str(lin_path), "--attested-by", "ci-runner",
                                "--recorded-at", "2026-12-13T10:00:00Z",
                            ],
                            capture_output=True, text=True, check=False,
                        )
                        self.assertEqual(r_ing.returncode, 0, r_ing.stderr)
                        r_ev = subprocess.run(
                            [
                                sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                                "--policy", str(pol_path), "--ledger", str(led_path), "--json",
                            ],
                            capture_output=True, text=True, check=False,
                        )
                        self.assertEqual(r_ev.returncode, exp_rc, r_ev.stderr)
                        v = json.loads(r_ev.stdout)
                        self.assertEqual(v["verdict"], exp_verdict)
                        self.assertEqual(v["ledger"]["admissible_trials"], exp_adm)
                        self.assertEqual(v["ledger"]["unobservable_trials"], exp_unobs)
                        self.assertTrue(v["observation"]["policy_explicit"])
                        oc = v["observation"]["origin_counts"]
                        self.assertEqual(oc["model_evaluation"]["successes"], 73)
                        self.assertEqual(oc["model_evaluation"]["failures"], 0)
                        self.assertEqual(oc["timeout"]["failures"], exp_to_fail)
                        self.assertEqual(oc["timeout"]["unobservable"], exp_to_unobs)

            # Fail-closed mismatch: ledger has outcome=None with outcome_origin='timeout' when policy on_timeout='failure'
            pol_fail = _sample_policy()
            pol_fail["observation_policy"] = {
                "claim_scope": "all_attempted_units",
                "on_timeout": "failure",
                "on_runner_error": "failure",
                "on_scorer_error": "unobservable",
            }
            p_obj, p_dig, p_sp = validate_policy_dict(pol_fail)
            _, bad_lines, _ = _make_ledger(
                pol_fail,
                [0, None],
                mutate=lambda seq, e: e.__setitem__("outcome_origin", "timeout") if seq == 2 else None,
            )
            v_mis = evaluate_ledger(p_obj, p_dig, p_sp, bad_lines)
            self.assertEqual(v_mis["verdict"], "incomparabile")
            self.assertIn("observation_policy_mismatch", [d["code"] for d in v_mis["diagnostics"]])

    def test_p0_missingness_sensitivity_m_null_vs_m_fail(self) -> None:
        pol = _sample_policy(max_trials=500)
        pol["stop_rules"]["max_unobservable_count"] = 3
        pol["stop_rules"]["max_unobservable_rate"] = 0.05
        pol["observation_policy"] = {
            "claim_scope": "all_attempted_units",
            "on_timeout": "unobservable",
            "on_runner_error": "unobservable",
            "on_scorer_error": "unobservable",
        }
        p_obj, digest, spec = validate_policy_dict(pol)

        # M_null: 70 successes + 3 timeouts (null) + 3 successes => crosses under M_null, flips under M_fail!
        _, lines_null, cp_null = _make_ledger(pol, [0] * 70 + [None] * 3 + [0] * 3)
        v_null = evaluate_ledger(p_obj, digest, spec, lines_null, checkpoint=cp_null)
        self.assertEqual(v_null["verdict"], "soglia_superata")
        self.assertAlmostEqual(v_null["statistics"]["e_value"], 20.3023, places=3)
        sens_null = v_null["sensitivity"]
        self.assertEqual(sens_null["primary_verdict_m_null"], "soglia_superata")
        self.assertEqual(sens_null["prudent_verdict_m_fail"], "prosegui")
        self.assertEqual(sens_null["prudent_failures"], 3)
        self.assertEqual(sens_null["prudent_trials"], 76)
        self.assertAlmostEqual(sens_null["prudent_e_value"], 0.1624, places=3)
        self.assertTrue(sens_null["verdict_changed"])
        self.assertTrue(sens_null["claim_limited"])
        self.assertEqual(sens_null["effective_claim_scope"], "evaluable_responses_only_sensitive_to_missingness")
        diag_codes = [d["code"] for d in v_null["diagnostics"]]
        self.assertIn("missingness_sensitivity_verdict_flip", diag_codes)
        self.assertIn("claim_scope_limited_by_missingness", diag_codes)
        self.assertTrue(any("Missingness sensitivity" in lim for lim in v_null["limitations"]))

        # M_fail: 70 successes + 3 explicit failures + 3 successes => prosegui, different explanation!
        _, lines_fail, cp_fail = _make_ledger(pol, [0] * 70 + [1] * 3 + [0] * 3)
        v_fail = evaluate_ledger(p_obj, digest, spec, lines_fail, checkpoint=cp_fail)
        self.assertEqual(v_fail["verdict"], "prosegui")
        self.assertFalse(v_fail["sensitivity"]["verdict_changed"])
        self.assertFalse(v_fail["sensitivity"]["claim_limited"])
        self.assertNotEqual(v_null["sensitivity"]["explanation"], v_fail["sensitivity"]["explanation"])

    def test_p0_brief_md_closure_label_scope_and_unanchored_tail(self) -> None:
        from riskweir_core import render_brief, render_markdown

        # A40 (open prosegui -> 'continua')
        pol_open = _sample_policy(max_trials=500)
        p_o, d_o, s_o = validate_policy_dict(pol_open)
        _, lines_40, cp_40 = _make_ledger(pol_open, [0] * 40)
        v_open = evaluate_ledger(p_o, d_o, s_o, lines_40, checkpoint=cp_40)
        b_open = render_brief(v_open)
        m_open = render_markdown(v_open)
        self.assertLessEqual(len(b_open.encode("utf-8")), 1200)
        self.assertIn("prosegui (continua)", b_open)
        self.assertIn("unit=single item", b_open)
        self.assertIn("population=test population", b_open)
        self.assertIn("head_anchored=true unanchored_tail=0", b_open)
        self.assertIn("(continua)", m_open)
        self.assertIn("**Sampling unit:** single item", m_open)
        self.assertIn("**Target population:** test population", m_open)

        # A_cap (closed prosegui -> 'chiuso senza superamento', JSON verdict & exit 1 preserved)
        pol_cap = _sample_policy(max_trials=40)
        p_c, d_c, s_c = validate_policy_dict(pol_cap)
        _, lines_cap, cp_cap = _make_ledger(pol_cap, [0] * 40)
        v_cap = evaluate_ledger(p_c, d_c, s_c, lines_cap, checkpoint=cp_cap)
        self.assertEqual(v_cap["verdict"], "prosegui")
        self.assertTrue(v_cap["stopping"]["closed"])
        self.assertFalse(v_cap["stopping"]["can_continue"])
        b_cap = render_brief(v_cap)
        m_cap = render_markdown(v_cap)
        self.assertLessEqual(len(b_cap.encode("utf-8")), 1200)
        self.assertIn("chiuso senza superamento: max_trials_reached", b_cap)
        self.assertIn("chiuso senza superamento", m_cap)
        self.assertIn("do not collect additional trials", m_cap)

        # L_old_good: 73 trials anchored only at seq=40 => unanchored_tail_len=33, head_anchored=False
        _, lines_73, _ = _make_ledger(pol_open, [0] * 73)
        old_cp = {
            "schema_version": "riskweir.checkpoint/1",
            "family_id": p_o["family_id"],
            "policy_digest": d_o,
            "sequence": 40,
            "entry_hash": json.loads(lines_73[39])["entry_hash"],
        }
        v_old = evaluate_ledger(p_o, d_o, s_o, lines_73, checkpoint=old_cp)
        self.assertEqual(v_old["verdict"], "soglia_superata")
        self.assertTrue(v_old["checkpoint"]["verified"])
        self.assertFalse(v_old["checkpoint"]["head_anchored"])
        self.assertEqual(v_old["checkpoint"]["unanchored_tail_len"], 33)
        self.assertIn("checkpoint_head_unanchored", [d["code"] for d in v_old["diagnostics"]])
        self.assertIn("head_anchored=false unanchored_tail=33", render_brief(v_old))
        self.assertIn("unanchored_tail_len=33", render_markdown(v_old))

        # L_short (truncated vs cp at 73) => incomparabile, unanchored_tail_len=None
        cp_73 = {
            "schema_version": "riskweir.checkpoint/1",
            "family_id": p_o["family_id"],
            "policy_digest": d_o,
            "sequence": 73,
            "entry_hash": json.loads(lines_73[72])["entry_hash"],
        }
        v_short = evaluate_ledger(p_o, d_o, s_o, lines_73[:40], checkpoint=cp_73)
        self.assertEqual(v_short["verdict"], "incomparabile")
        self.assertFalse(v_short["checkpoint"]["head_anchored"])
        self.assertIsNone(v_short["checkpoint"]["unanchored_tail_len"])

        # L_absent (no checkpoint) => unanchored_tail_len == head_sequence
        v_abs = evaluate_ledger(p_o, d_o, s_o, lines_73, require_checkpoint=True)
        self.assertEqual(v_abs["verdict"], "incomparabile")
        self.assertFalse(v_abs["checkpoint"]["head_anchored"])
        self.assertEqual(v_abs["checkpoint"]["unanchored_tail_len"], 73)

    def test_p0_assignment_manifest_prefix_blocks_permutation_invariance_and_deadline(self) -> None:
        manifest = [f"u-{i:03d}" for i in range(1, 101)]
        slow_fail_set = {20, 40, 60, 80, 100}

        def build_manifest_ledger(pol: dict[str, Any], order_1based: list[int], *, mutate=None) -> list[str]:
            p_obj, dig, _ = validate_policy_dict(pol)
            lin = _lineage_from_policy(p_obj)
            prev = GENESIS_PREV_HASH
            lines = []
            for seq, unit_num in enumerate(order_1based, start=1):
                ent = {
                    "schema_version": "riskweir.run/1",
                    "entry_type": "trial",
                    "family_id": p_obj["family_id"],
                    "policy_digest": dig,
                    "sequence": seq,
                    "recorded_at": "2026-12-13T10:00:00Z",
                    "prev_hash": prev,
                    "attempt_id": f"att-{unit_num:03d}",
                    "unit_id": f"u-{unit_num:03d}",
                    "seed": 5000 + unit_num,
                    "cluster_id": None,
                    "outcome": 1 if unit_num in slow_fail_set else 0,
                    "unobservable_reason": None,
                    "invalidation_reason": None,
                    "lineage": dict(lin),
                    "protocol_attestation": {
                        "status": "attested_iid",
                        "attested_by": "ci-runner",
                        "sampling_plan_id": p_obj["lineage_pin"]["sampling_plan"]["plan_id"],
                    },
                }
                if mutate is not None:
                    mutate(unit_num, ent)
                eh = compute_entry_hash(ent)
                ent["entry_hash"] = eh
                prev = eh
                lines.append(canonical_json_bytes(ent).decode("utf-8"))
            return lines

        pol_pref = _sample_policy(max_trials=500, allow_entries_after_crossing=False)
        pol_pref["lineage_pin"]["sampling_plan"]["assignment_manifest"] = manifest
        pol_pref["lineage_pin"]["sampling_plan"]["evaluation_order"] = "assigned_prefix"
        pol_pref["lineage_pin"]["sampling_plan"]["manifest_deadline_at"] = "2026-12-13T11:00:00Z"
        p_obj, dig, spec = validate_policy_dict(pol_pref)

        # 95 fast successes arrive first (missing u-020, u-040, u-060, u-080, u-100)
        fast_95 = [i for i in range(1, 101) if i not in slow_fail_set]
        v_95 = evaluate_ledger(p_obj, dig, spec, build_manifest_ledger(pol_pref, fast_95))
        self.assertEqual(v_95["verdict"], "prosegui")
        self.assertEqual(v_95["ledger"]["admissible_trials"], 19)
        self.assertEqual(v_95["assignment"]["evaluated_prefix_len"], 19)
        self.assertEqual(v_95["assignment"]["queued_out_of_order_trials"], 76)
        self.assertEqual(v_95["assignment"]["pending_assigned_units"], 5)
        self.assertEqual(v_95["assignment"]["blocking_gap_unit_id"], "u-020")
        self.assertIn("out_of_order_prefix_blocked", [d["code"] for d in v_95["diagnostics"]])

        # Permuting the 95 arrivals produces IDENTICAL statistics on the same complete prefix!
        v_95_rev = evaluate_ledger(p_obj, dig, spec, build_manifest_ledger(pol_pref, list(reversed(fast_95))))
        self.assertEqual(v_95["statistics"], v_95_rev["statistics"])
        self.assertEqual(v_95["assignment"]["evaluated_prefix_len"], v_95_rev["assignment"]["evaluated_prefix_len"])

        # Evaluating past manifest_deadline_at exposes overdue missing units
        v_exp = evaluate_ledger(
            p_obj, dig, spec, build_manifest_ledger(pol_pref, fast_95), as_of="2026-12-13T12:00:00Z"
        )
        self.assertEqual(v_exp["assignment"]["expired_missing_units"], ["u-020", "u-040", "u-060", "u-080", "u-100"])
        self.assertIn("assigned_units_deadline_expired", [d["code"] for d in v_exp["diagnostics"]])

        # Once all 100 arrive, planned order vs fast-first order vs reversed order produce IDENTICAL verdict & E_t (~0.0161)
        all_planned = list(range(1, 101))
        all_fast_first = fast_95 + sorted(slow_fail_set)
        all_reversed = list(reversed(all_planned))
        v_plan = evaluate_ledger(p_obj, dig, spec, build_manifest_ledger(pol_pref, all_planned))
        v_ff = evaluate_ledger(p_obj, dig, spec, build_manifest_ledger(pol_pref, all_fast_first))
        v_rev = evaluate_ledger(p_obj, dig, spec, build_manifest_ledger(pol_pref, all_reversed))
        for vx in (v_plan, v_ff, v_rev):
            self.assertEqual(vx["verdict"], "prosegui")
            self.assertEqual(vx["assignment"]["evaluated_prefix_len"], 100)
            self.assertEqual(vx["assignment"]["queued_out_of_order_trials"], 0)
            self.assertAlmostEqual(vx["statistics"]["e_value"], 0.0161, places=3)
        self.assertEqual(v_plan["statistics"], v_ff["statistics"])
        self.assertEqual(v_plan["statistics"], v_rev["statistics"])

        # Fixed-block evaluation (block_size=10): gap at index 19 => only 1 complete block (10 trials) evaluated
        pol_blk = _sample_policy(max_trials=500)
        pol_blk["lineage_pin"]["sampling_plan"]["assignment_manifest"] = manifest
        pol_blk["lineage_pin"]["sampling_plan"]["evaluation_order"] = "assigned_blocks"
        pol_blk["lineage_pin"]["sampling_plan"]["block_size"] = 10
        pb_obj, pb_dig, pb_spec = validate_policy_dict(pol_blk)
        v_blk = evaluate_ledger(pb_obj, pb_dig, pb_spec, build_manifest_ledger(pol_blk, fast_95))
        self.assertEqual(v_blk["assignment"]["complete_blocks"], 1)
        self.assertEqual(v_blk["assignment"]["evaluated_prefix_len"], 10)
        self.assertEqual(v_blk["assignment"]["queued_out_of_order_trials"], 85)

        # Unassigned unit_id outside manifest fails closed
        bad_lines = build_manifest_ledger(
            pol_pref, [1], mutate=lambda _, e: e.__setitem__("unit_id", "rogue-unit-999")
        )
        v_rogue = evaluate_ledger(p_obj, dig, spec, bad_lines)
        self.assertEqual(v_rogue["verdict"], "incomparabile")
        self.assertIn("unassigned_unit_id", [d["code"] for d in v_rogue["diagnostics"]])

        # Attempt deadline enforcement: ingest converts expired attempt to failure (default fail-closed),
        # and raw ledger claiming outcome=0 past deadline fails closed as deadline_violation
        pol_dl = _sample_policy(max_trials=50)
        pol_dl["lineage_pin"]["sampling_plan"]["assignment_manifest"] = ["u-001", "u-002"]
        pol_dl["lineage_pin"]["sampling_plan"]["attempt_deadline_seconds"] = 5.0
        pdl_obj, pdl_dig, pdl_spec = validate_policy_dict(pol_dl)
        late_ok = build_manifest_ledger(
            pol_dl, [1], mutate=lambda _, e: e.update({"elapsed_seconds": 9.5, "outcome": 0})
        )
        v_dl_bad = evaluate_ledger(pdl_obj, pdl_dig, pdl_spec, late_ok)
        self.assertEqual(v_dl_bad["verdict"], "incomparabile")
        self.assertIn("deadline_violation", [d["code"] for d in v_dl_bad["diagnostics"]])

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            pp = td / "pol_dl.json"
            pp.write_text(json.dumps(pol_dl), encoding="utf-8")
            lp = td / "lin.json"
            lp.write_text(json.dumps(_lineage_from_policy(pol_dl)), encoding="utf-8")
            inp = td / "in.jsonl"
            inp.write_text(
                json.dumps({"attempt_id": "a1", "unit_id": "u-001", "seed": 1, "outcome": 0, "elapsed_seconds": 8.0}) + "\n",
                encoding="utf-8",
            )
            led = td / "led.jsonl"
            r = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "ingest",
                    "--policy", str(pp), "--ledger", str(led), "--input", str(inp),
                    "--lineage-file", str(lp), "--attested-by", "ci-runner",
                    "--recorded-at", "2026-12-13T10:00:00Z",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            row = json.loads(led.read_text(encoding="utf-8").strip())
            self.assertEqual(row["outcome"], 1)
            self.assertEqual(row["outcome_origin"], "timeout")
            self.assertEqual(row["assigned_index"], 0)

    def test_r1_evidence_scope_free_advisory_and_action_scope_gate_m_null_vs_m_fail(self) -> None:
        import os
        import textwrap

        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        py_start = action_text.index("python3 -I -B -X utf8 - <<'PY'\n") + len("python3 -I -B -X utf8 - <<'PY'\n")
        py_end = action_text.rindex("\n        PY")
        action_script = textwrap.dedent(action_text[py_start:py_end])

        def run_action(env_overrides: dict[str, str]) -> subprocess.CompletedProcess[str]:
            env = dict(os.environ) | {
                "ACTION_PATH": str(REPO_ROOT),
                "RW_FORMAT": "md",
                "RW_WRITE_SUMMARY": "true",
                "RISKWEIR_EDITION": "free",
            } | env_overrides
            return subprocess.run(
                [sys.executable, "-I", "-B", "-X", "utf8", "-c", action_script],
                capture_output=True, text=True, check=False, env=env,
            )

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            # Policy declares all_attempted_units while timeouts are mapped to unobservable
            pol = _sample_policy(max_trials=500, allow_entries_after_crossing=True)
            pol["stop_rules"]["max_unobservable_count"] = 3
            pol["stop_rules"]["max_unobservable_rate"] = 0.05
            pol["observation_policy"] = {
                "claim_scope": "all_attempted_units",
                "on_timeout": "unobservable",
                "on_runner_error": "unobservable",
                "on_scorer_error": "unobservable",
            }
            pol_path = td / "pol.json"
            pol_path.write_text(json.dumps(pol), encoding="utf-8")

            # Case 1 (M_null crosses, M_fail stays prosegui): 70 pass + 3 null + 3 pass
            _, lines_mnull, cp_mnull = _make_ledger(pol, [0] * 70 + [None] * 3 + [0] * 3)
            led_mnull = td / "led_mnull.jsonl"
            led_mnull.write_text("\n".join(lines_mnull) + "\n", encoding="utf-8")
            cp_mnull_path = td / "cp_mnull.json"
            cp_mnull_path.write_text(json.dumps(cp_mnull), encoding="utf-8")

            env_free = dict(os.environ) | {"RISKWEIR_EDITION": "free"}
            ev_null = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                    "--policy", str(pol_path), "--ledger", str(led_mnull),
                    "--checkpoint", str(cp_mnull_path), "--require-checkpoint", "--json",
                ],
                capture_output=True, text=True, check=False, env=env_free,
            )
            self.assertEqual(ev_null.returncode, 0, ev_null.stderr)
            verdict_mnull_path = td / "verdict_mnull.json"
            verdict_mnull_path.write_text(ev_null.stdout, encoding="utf-8")

            # Free unsigned advisory export-evidence MUST preserve R1 scope fields and refuse positive_support!
            rec_mnull = td / "mnull.receipt"
            exp_null = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "export-evidence",
                    "--verdict", str(verdict_mnull_path), "--policy", str(pol_path),
                    "--ledger", str(led_mnull), "--checkpoint", str(cp_mnull_path),
                    "--observed-at", "2026-12-15T10:00:00Z", "--out", str(rec_mnull),
                ],
                capture_output=True, text=True, check=False, env=env_free,
            )
            self.assertEqual(exp_null.returncode, 0, exp_null.stderr)
            doc_mnull = json.loads(rec_mnull.read_text(encoding="utf-8"))
            res_mnull = doc_mnull["body"]["result"]
            self.assertEqual(res_mnull["verdict"], "soglia_superata")
            self.assertFalse(res_mnull["positive_support"])
            self.assertEqual(res_mnull["declared_population"], "all_attempted_units")
            self.assertEqual(res_mnull["effective_population"], "evaluable_responses_only_sensitive_to_missingness")
            self.assertTrue(res_mnull["claim_restricted"])
            self.assertIn("missingness_sensitivity_verdict_flip", res_mnull["restriction_reasons"])
            self.assertIn("claim_scope_limited_by_missingness", res_mnull["restriction_reasons"])
            self.assertEqual(res_mnull["missingness_sensitivity"]["prudent_verdict_m_fail"], "prosegui")
            self.assertTrue(res_mnull["prefix_complete"])
            self.assertTrue(res_mnull["head_anchored"])
            self.assertEqual(res_mnull["custody"], "none")
            self.assertTrue(res_mnull["advisory"])
            self.assertIsNone(res_mnull["owner_decision"])
            self.assertEqual(res_mnull["action_authority"], "none")

            # Free offline verify-evidence succeeds deterministically
            ver_null = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "verify-evidence",
                    "--receipt", str(rec_mnull), "--verdict", str(verdict_mnull_path),
                    "--policy", str(pol_path), "--ledger", str(led_mnull), "--checkpoint", str(cp_mnull_path),
                ],
                capture_output=True, text=True, check=False, env=env_free,
            )
            self.assertEqual(ver_null.returncode, 0, ver_null.stderr)
            ver_null_doc = json.loads(ver_null.stdout)
            self.assertTrue(ver_null_doc["verified"])
            self.assertTrue(ver_null_doc["advisory"])
            self.assertEqual(ver_null_doc["custody"], "none")

            # action.yml in gate mode with required-scope=policy (all_attempted_units) MUST FAIL (exit 1)!
            gh_out = td / "gh_out_fail.txt"
            gh_sum = td / "gh_sum_fail.md"
            r_act_fail = run_action({
                "RW_POLICY": str(pol_path),
                "RW_LEDGER": str(led_mnull),
                "RW_CHECKPOINT": str(cp_mnull_path),
                "RW_REQUIRE_CHECKPOINT": "true",
                "RW_MODE": "gate",
                "RW_REQUIRED_SCOPE": "policy",
                "GITHUB_OUTPUT": str(gh_out),
                "GITHUB_STEP_SUMMARY": str(gh_sum),
            })
            self.assertEqual(r_act_fail.returncode, 1, r_act_fail.stderr)
            self.assertIn("required scope 'all_attempted_units' not satisfied", r_act_fail.stderr)
            out_map = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line)
            self.assertEqual(out_map["verdict"], "soglia_superata")
            self.assertEqual(out_map["declared-scope"], "all_attempted_units")
            self.assertEqual(out_map["effective-scope"], "evaluable_responses_only_sensitive_to_missingness")
            self.assertEqual(out_map["claim-restricted"], "true")
            self.assertEqual(out_map["scope-satisfied"], "false")
            self.assertEqual(out_map["action-authority"], "none")
            self.assertIn("Scope gate not satisfied", gh_sum.read_text(encoding="utf-8"))

            # Same ledger in action.yml with required-scope=evaluable_responses_only passes gate mode
            r_act_eval = run_action({
                "RW_POLICY": str(pol_path),
                "RW_LEDGER": str(led_mnull),
                "RW_CHECKPOINT": str(cp_mnull_path),
                "RW_REQUIRE_CHECKPOINT": "true",
                "RW_MODE": "gate",
                "RW_REQUIRED_SCOPE": "evaluable_responses_only",
            })
            self.assertEqual(r_act_eval.returncode, 0, r_act_eval.stderr)

            # Case 2 (M_fail ALSO crosses): 3 null + 195 pass (E_fail = (99/95)^195 * (1/5)^3 = 25.03 >= 20)
            _, lines_both, cp_both = _make_ledger(pol, [None] * 3 + [0] * 195)
            led_both = td / "led_both.jsonl"
            led_both.write_text("\n".join(lines_both) + "\n", encoding="utf-8")
            cp_both_path = td / "cp_both.json"
            cp_both_path.write_text(json.dumps(cp_both), encoding="utf-8")
            ev_both = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "evaluate",
                    "--policy", str(pol_path), "--ledger", str(led_both),
                    "--checkpoint", str(cp_both_path), "--require-checkpoint", "--json",
                ],
                capture_output=True, text=True, check=False, env=env_free,
            )
            self.assertEqual(ev_both.returncode, 0, ev_both.stderr)
            verdict_both_path = td / "verdict_both.json"
            verdict_both_path.write_text(ev_both.stdout, encoding="utf-8")

            rec_both = td / "both.receipt"
            exp_both = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "export-evidence",
                    "--verdict", str(verdict_both_path), "--policy", str(pol_path),
                    "--ledger", str(led_both), "--checkpoint", str(cp_both_path),
                    "--observed-at", "2026-12-15T10:00:00Z", "--out", str(rec_both),
                ],
                capture_output=True, text=True, check=False, env=env_free,
            )
            self.assertEqual(exp_both.returncode, 0, exp_both.stderr)
            res_both = json.loads(rec_both.read_text(encoding="utf-8"))["body"]["result"]
            self.assertTrue(res_both["positive_support"])
            self.assertEqual(res_both["declared_population"], "all_attempted_units")
            self.assertEqual(res_both["effective_population"], "all_attempted_units")
            self.assertFalse(res_both["claim_restricted"])
            self.assertEqual(res_both["restriction_reasons"], [])
            self.assertEqual(res_both["missingness_sensitivity"]["prudent_verdict_m_fail"], "soglia_superata")

            # action.yml gate mode with required-scope=policy PASSES when M_fail also crosses!
            gh_out_ok = td / "gh_out_ok.txt"
            r_act_ok = run_action({
                "RW_POLICY": str(pol_path),
                "RW_LEDGER": str(led_both),
                "RW_CHECKPOINT": str(cp_both_path),
                "RW_REQUIRE_CHECKPOINT": "true",
                "RW_MODE": "gate",
                "RW_REQUIRED_SCOPE": "policy",
                "GITHUB_OUTPUT": str(gh_out_ok),
            })
            self.assertEqual(r_act_ok.returncode, 0, r_act_ok.stderr)
            ok_map = dict(line.split("=", 1) for line in gh_out_ok.read_text(encoding="utf-8").splitlines() if "=" in line)
            self.assertEqual(ok_map["scope-satisfied"], "true")
            self.assertEqual(ok_map["effective-scope"], "all_attempted_units")

    def test_free_estimate_rough_preview_and_tier_boundary(self) -> None:
        import os

        env_free = dict(os.environ) | {"RISKWEIR_EDITION": "free"}
        ex_pol = REPO_ROOT / "examples" / "standalone-alpha" / "eval-policy.json"

        r = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "estimate", "--policy", str(ex_pol), "--json"],
            capture_output=True, text=True, check=False, env=env_free,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)
        self.assertEqual(doc["schema_version"], "riskweir.estimate/1")
        self.assertTrue(doc["approximate"])
        self.assertIsNone(doc["owner_decision"])
        self.assertEqual(doc["action_authority"], "none")
        self.assertEqual(doc["min_zero_failure_trials"], 73)
        self.assertGreaterEqual(doc["estimated_trials_to_cross"], 73)
        self.assertLess(doc["estimated_inconclusive_probability"], 0.05)
        self.assertAlmostEqual(
            doc["estimated_crossing_probability"] + doc["estimated_inconclusive_probability"], 1.0, places=9
        )

        # Horizon below min_zero_failure_trials -> 100% inconclusive
        r_short = subprocess.run(
            [
                sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "estimate",
                "--theta0", "0.05", "--q", "0.01", "--alpha", "0.05",
                "--max-trials", "50", "--expected-p", "0.01", "--json",
            ],
            capture_output=True, text=True, check=False, env=env_free,
        )
        self.assertEqual(r_short.returncode, 0, r_short.stderr)
        short_doc = json.loads(r_short.stdout)
        self.assertEqual(short_doc["estimated_inconclusive_probability"], 1.0)
        self.assertEqual(short_doc["estimated_crossing_probability"], 0.0)

        # Negative-drift H1 band (p = 0.03 in [p*, 0.05)) -> no positive drift trials estimate
        r_neg = subprocess.run(
            [
                sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "estimate",
                "--theta0", "0.05", "--q", "0.01", "--alpha", "0.05",
                "--max-trials", "500", "--expected-p", "0.03", "--format", "brief",
            ],
            capture_output=True, text=True, check=False, env=env_free,
        )
        self.assertEqual(r_neg.returncode, 0, r_neg.stderr)
        self.assertIn("non-positive drift", r_neg.stdout)

        # Overriding policy params fails closed (exit 3)
        r_bad = subprocess.run(
            [
                sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), "estimate",
                "--policy", str(ex_pol), "--alpha", "0.1",
            ],
            capture_output=True, text=True, check=False, env=env_free,
        )
        self.assertEqual(r_bad.returncode, 3)

    def test_ci_exclusion_diagnostics_and_independence_boundary_before_verdict(self) -> None:
        from riskweir_core import render_brief, render_markdown, summarize_exclusions

        pol = _sample_policy(max_trials=500)
        p_obj, dig, spec = validate_policy_dict(pol)

        cases = (
            ("family_identity_or_lineage_changed", lambda s, e: e["lineage"].__setitem__("prompt_digest", "sha256:" + "9" * 64) if s == 2 else None),
            ("duplicate_or_replay", lambda s, e: e.__setitem__("unit_id", "unit-0001") if s == 2 else None),
            ("sampling_unit_or_correlation_undefensible", lambda s, e: e["protocol_attestation"].__setitem__("status", "correlated") if s == 2 else None),
        )
        for expected_cat, mut in cases:
            with self.subTest(category=expected_cat):
                _, lines, _ = _make_ledger(pol, [0, 0], mutate=mut)
                v = evaluate_ledger(p_obj, dig, spec, lines)
                self.assertEqual(v["verdict"], "incomparabile")
                ex = summarize_exclusions(v)
                self.assertTrue(any(item["category"] == expected_cat for item in ex), ex)
                self.assertTrue(all(item["next_action"].strip() for item in ex))

                md = render_markdown(v)
                brief = render_brief(v)
                self.assertLessEqual(len(brief.encode("utf-8")), 1200)
                # Independence assumption boundary MUST appear BEFORE the verdict in both md and brief!
                self.assertLess(md.index("Independence Assumption Boundary"), md.index("# Riskweir Evaluation Report"))
                self.assertLess(brief.index("independence_boundary:"), brief.index("riskweir verdict:"))
                self.assertIn("Excluded Session Diagnostics & Next Actions", md)
                self.assertIn(expected_cat, md)
                self.assertIn(f"exclusion_next_action({expected_cat})", brief)

    def test_readme_and_templates_no_unresolved_placeholders_and_suite_selector(self) -> None:
        import re

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        wf_template = (REPO_ROOT / "templates" / "workflows" / "riskweir-eval.yml").read_text(encoding="utf-8")
        bad_ref = re.compile(r"uses:\s*[^\s#]+@(?:<[^>]+>|main|master)\b|<release-sha>", re.I)
        self.assertIsNone(bad_ref.search(readme), "README.md contains unresolved placeholder or @main ref")
        self.assertIsNone(bad_ref.search(wf_template), "workflow template contains unresolved placeholder or @main ref")

        # Precision 61.07% distinction (nominal 5%, single 4.61%, 20-run 61.07% theory vs 59.91% MC)
        self.assertIn("4.61%", readme)
        self.assertIn("61.07%", readme)
        self.assertIn("59.91%", readme)
        # Compact 6-tool rad-ox selector
        for tool in ("DRIFT", "Countergreen", "Assertide", "Keelpin", "Riskweir", "Tarebeam"):
            self.assertIn(tool, readme)

        # Validation report exact 1,200 IID theoretical column + preserved MC counts
        val_report = (REPO_ROOT / "docs" / "validation-report.md").read_text(encoding="utf-8")
        for token in ("4.93120%", "61.06574%", "24.25655%", "447 / 10000", "5991 / 10000", "2368 / 10000"):
            self.assertIn(token, val_report)


if __name__ == "__main__":
    unittest.main()
