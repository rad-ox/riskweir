#!/usr/bin/env python3
"""Characterization suite pinning Riskweir core canonical outputs, digests, and CLI contracts.

Establishes golden SHA-256 digests for canonical JSON payloads, brief/Markdown renderings,
exit codes, claim-scope restriction, rough estimate previews, Free unsigned advisory
evidence/1 receipts, Pro conjunctive `batch --mode all_of`, RW-E* error codes, and the
backwards-compatible `riskweir_core` symbol surface prior to modular decomposition.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
EXAMPLES_DIR = REPO_ROOT / "examples" / "standalone-alpha"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from eprocess import GENESIS_PREV_HASH, canonical_json_bytes, compute_entry_hash  # noqa: E402
import riskweir  # noqa: E402
import riskweir_core  # noqa: E402
from riskweir_editions import active_edition  # noqa: E402


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical_sha256(obj: Any) -> str:
    return _sha256(canonical_json_bytes(obj))


def _run_cli(*argv: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / "riskweir.py"), *argv],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        cwd=REPO_ROOT,
    )


def _char_policy(
    family_id: str,
    *,
    claim_scope: str = "all_attempted_units",
    allow_entries_after_crossing: bool = True,
    max_trials: int = 500,
) -> dict[str, Any]:
    return {
        "schema_version": "riskweir.policy/1",
        "family_id": family_id,
        "family_registry_ref": f"registry://char/{family_id}",
        "null_threshold": 0.05,
        "alpha": 0.05,
        "e_process_rule": {"rule_id": "bernoulli_lr_v1", "alternative_q": 0.01},
        "lineage_pin": {
            "model_id": "model-char",
            "model_digest": "sha256:" + ("1" * 64),
            "prompt_id": "prompt-char",
            "prompt_digest": "sha256:" + ("2" * 64),
            "dataset_id": "ds-char",
            "dataset_digest": "sha256:" + ("3" * 64),
            "split": "holdout",
            "runner_id": "runner-char",
            "runner_version": "1.0.0",
            "scorer_id": "scorer-char",
            "scorer_digest": "sha256:" + ("4" * 64),
            "failure_criterion": "outcome=1 on error",
            "generation_config": {"temperature": 0.0},
            "sampling_plan": {
                "plan_id": "char-plan-v1",
                "seed_policy": "unique_per_trial",
                "require_unique_unit_id": True,
                "require_unique_cluster_id": False,
            },
        },
        "assumptions": {
            "population": "Characterization population",
            "sampling_unit": "Single characterization unit",
            "protocol": "bernoulli_iid_v1",
            "require_attested_protocol": True,
            "authorized_attestors": ["char-attestor"],
            "admissibility_criteria": ["iid draw"],
        },
        "observation_policy": {
            "claim_scope": claim_scope,
            "on_timeout": "unobservable",
            "on_runner_error": "unobservable",
            "on_scorer_error": "unobservable",
        },
        "stop_rules": {
            "crossing_threshold_formula": "1/alpha",
            "max_trials": max_trials,
            "futility_min_log_e": -6.0,
            "max_unobservable_count": 5,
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


def _build_chained_ledger(
    policy: dict[str, Any],
    outcomes: list[int | None],
    *,
    mutate: Any = None,
) -> tuple[list[str], dict[str, Any]]:
    pol_obj, digest, _ = riskweir_core.validate_policy_dict(policy)
    lin = _lineage_from_policy(pol_obj)
    prev = GENESIS_PREV_HASH
    lines: list[str] = []
    for idx, out in enumerate(outcomes, start=1):
        entry: dict[str, Any] = {
            "schema_version": "riskweir.run/1",
            "entry_type": "trial",
            "family_id": pol_obj["family_id"],
            "policy_digest": digest,
            "sequence": idx,
            "recorded_at": "2026-12-15T00:00:00Z",
            "prev_hash": prev,
            "attempt_id": f"att-{idx:04d}",
            "unit_id": f"unit-{idx:04d}",
            "seed": 2000 + idx,
            "cluster_id": f"cl-{idx:04d}",
            "outcome": out,
            "unobservable_reason": "timeout" if out is None else None,
            "invalidation_reason": None,
            "lineage": dict(lin),
            "protocol_attestation": {
                "status": "attested_iid",
                "attested_by": "char-attestor",
                "sampling_plan_id": pol_obj["lineage_pin"]["sampling_plan"]["plan_id"],
            },
        }
        if mutate is not None:
            mutate(idx, entry)
        entry["entry_hash"] = compute_entry_hash(entry)
        prev = entry["entry_hash"]
        lines.append(canonical_json_bytes(entry).decode("utf-8"))
    checkpoint = {
        "schema_version": "riskweir.checkpoint/1",
        "family_id": pol_obj["family_id"],
        "policy_digest": digest,
        "sequence": len(outcomes),
        "entry_hash": prev,
    }
    return lines, checkpoint


class TestCoreCharacterization(unittest.TestCase):
    """Golden characterization tests across all critical Riskweir core & CLI paths."""

    def test_standalone_examples_verdicts_digests_and_renderings(self) -> None:
        pol_path = EXAMPLES_DIR / "eval-policy.json"

        r_val = _run_cli("validate-policy", "--policy", str(pol_path), "--json")
        self.assertEqual(r_val.returncode, 0, r_val.stderr)
        val_doc = json.loads(r_val.stdout)
        self.assertEqual(
            val_doc["policy_digest"],
            "sha256:5eec91a017e3a0324742a340ea462590b35d847295d60c444c71411d3101414a",
        )
        self.assertEqual(
            _canonical_sha256(val_doc),
            "sha256:5321e21d46d08637d6ed9adb2b401f085906c6ad596d5f5ffd084b68da365197",
        )

        cases = (
            (
                "soglia-superata",
                "checkpoint-soglia-superata.json",
                0,
                "soglia_superata",
                "sha256:324eb5784425fc7006ae89fb1b65b73f8871b0847a61f22d02f72cd542d88c05",
                "sha256:faf68e94d808e028685ccd8ee5c1414d32723b4debfad8d7edc37ad88a230b08",
                "sha256:d1384b2f95c1657fbcbb40b77c06b52a4517a6d94aa22e65b493af1a91076567",
                "sha256:5e377800f9da7bfa663ccd581d12f9f4bd241ac30e1bc5759325fb63592e3e8a",
            ),
            (
                "prosegui",
                "checkpoint-prosegui.json",
                1,
                "prosegui",
                "sha256:2cb85d4621f3dd9b88a0e195b14378bd3a2748ff411304c9c07c84488f38868a",
                "sha256:a93f8b47ce36578b621b71211d79e30101a7ac95401ddb44e03e71c05ba570d6",
                "sha256:fc8266d015d88e7a782bbe0d65916da062691eba9edd10d16b2a77480362f2d6",
                "sha256:c5eb5fa3b0b677addb8a7e96453ff85f0a7b3daca322dd028b1948d475589046",
            ),
            (
                "incomparabile-prompt-drift",
                None,
                2,
                "incomparabile",
                "sha256:07be70ea19f727ac1049414c1438e2269ec9cd841db3758fbf108a5ab2acf518",
                "sha256:b585f384601ae3751d786063408ab37cd21025503bb9b6ac7c8255bd464ef555",
                "sha256:e58d11c6a05b127df35d63c0b5f9818a1b47dfe78ba146e2fbbda7466f1b455f",
                None,
            ),
        )
        for name, cp_name, exp_rc, exp_verdict, exp_json_sha, exp_brief_sha, exp_md_sha, exp_cp_sha in cases:
            with self.subTest(fixture=name):
                cmd = ["evaluate", "--policy", str(pol_path), "--ledger", str(EXAMPLES_DIR / f"runs-{name}.jsonl")]
                if cp_name:
                    cmd += ["--checkpoint", str(EXAMPLES_DIR / cp_name), "--require-checkpoint"]
                rj = _run_cli(*cmd, "--json")
                rb = _run_cli(*cmd, "--format", "brief")
                rm = _run_cli(*cmd, "--format", "md")
                self.assertEqual(rj.returncode, exp_rc, rj.stderr)
                self.assertEqual(rb.returncode, exp_rc, rb.stderr)
                self.assertEqual(rm.returncode, exp_rc, rm.stderr)

                doc = json.loads(rj.stdout)
                self.assertEqual(doc["verdict"], exp_verdict)
                self.assertIsNone(doc["owner_decision"])
                self.assertEqual(doc["action_authority"], "none")
                self.assertEqual(_canonical_sha256(doc), exp_json_sha)
                self.assertEqual(_sha256(rb.stdout.encode("utf-8")), exp_brief_sha)
                self.assertEqual(_sha256(rm.stdout.encode("utf-8")), exp_md_sha)
                self.assertLessEqual(len(rb.stdout.encode("utf-8")), 1200)

                # Direct render_brief / render_markdown API parity with CLI stdout
                self.assertEqual(riskweir_core.render_brief(doc), rb.stdout)
                self.assertEqual(riskweir_core.render_markdown(doc), rm.stdout)

                if exp_cp_sha is not None:
                    rcp = _run_cli("checkpoint", "--policy", str(pol_path), "--ledger", str(EXAMPLES_DIR / f"runs-{name}.jsonl"))
                    self.assertEqual(rcp.returncode, 0, rcp.stderr)
                    self.assertEqual(_canonical_sha256(json.loads(rcp.stdout)), exp_cp_sha)

    def test_verify_cli_parity_and_tamper_detection_digests(self) -> None:
        pol_path = EXAMPLES_DIR / "eval-policy.json"
        led_path = EXAMPLES_DIR / "runs-soglia-superata.jsonl"
        cp_path = EXAMPLES_DIR / "checkpoint-soglia-superata.json"

        ev = _run_cli(
            "evaluate",
            "--policy", str(pol_path),
            "--ledger", str(led_path),
            "--checkpoint", str(cp_path),
            "--require-checkpoint",
            "--json",
        )
        self.assertEqual(ev.returncode, 0, ev.stderr)

        with tempfile.TemporaryDirectory(dir=REPO_ROOT) as tmp:
            td = Path(tmp)
            ver_ok = td / "verdict_ok.json"
            ver_ok.write_text(ev.stdout, encoding="utf-8")
            rv_ok = _run_cli(
                "verify",
                "--verdict", str(ver_ok),
                "--policy", str(pol_path),
                "--ledger", str(led_path),
                "--checkpoint", str(cp_path),
                "--require-checkpoint",
                "--json",
            )
            self.assertEqual(rv_ok.returncode, 0, rv_ok.stderr)
            self.assertEqual(
                _canonical_sha256(json.loads(rv_ok.stdout)),
                "sha256:d7b27559a68a6a6a96f9155954f78d5be1e7f393e18c0909957226185bce3261",
            )

            tampered = json.loads(ev.stdout)
            tampered["verdict"] = "prosegui"
            ver_bad = td / "verdict_bad.json"
            ver_bad.write_text(json.dumps(tampered), encoding="utf-8")
            rv_bad = _run_cli(
                "verify",
                "--verdict", str(ver_bad),
                "--policy", str(pol_path),
                "--ledger", str(led_path),
                "--checkpoint", str(cp_path),
                "--require-checkpoint",
                "--json",
            )
            self.assertEqual(rv_bad.returncode, 2, rv_bad.stderr)
            self.assertEqual(
                _canonical_sha256(json.loads(rv_bad.stdout)),
                "sha256:f78baeb3b1f677c492e2dbf903277316a138543f1f03d416a1e6214975bacd93",
            )

    def test_claim_restricted_effective_population_and_free_advisory_evidence(self) -> None:
        env_free = {"RISKWEIR_EDITION": "free"}
        with tempfile.TemporaryDirectory(dir=REPO_ROOT) as tmp:
            td = Path(tmp)
            pol = _char_policy("char-scope-a", claim_scope="all_attempted_units", allow_entries_after_crossing=True)
            pol_p = td / "pol_a.json"
            pol_p.write_bytes(canonical_json_bytes(pol))

            cases = (
                (
                    "restricted",
                    [0] * 70 + [None] * 3 + [0] * 3,
                    "sha256:799eb1bc33b485809c460f10580c4471406e4bb872ec01575a649f990b370649",
                    "sha256:06e2da70378491fb8725ea281df57a2eb32f2fc6ca68303dfaf213e61b4efefe",
                    "sha256:e3e6bc8d65169a72297b40f7aa2909c745887da4e4b1869a6fda47e9ab5af7b5",
                    "sha256:de64f8bdc8c0e224df403c165695b06fdf722f76e9ac396f76faa8df116c3c1e",
                    "sha256:724822b30f4cfac56f8db587e79e3fb54e4e54e40aa67d0bcbf4bad512d4ea21",
                    False,
                    True,
                    "evaluable_responses_only_sensitive_to_missingness",
                ),
                (
                    "unrestricted",
                    [None] * 3 + [0] * 195,
                    "sha256:07359af31d07af1b567076d327b5d92c2e186cc8c3d476b54b686d35bf105a53",
                    "sha256:6042b658165332cd883f30959a9a386e7d338579c55667fcf723c788b759452d",
                    "sha256:fb8221713d48be7e010fec2ec08d9a93648649285f4f7618d54d4ed437b8994b",
                    "sha256:78f3e569d949a1b2da5b4040b0bb5b479dc2471bed96d37926d348af39192602",
                    "sha256:e0545e033c5bf46f21927c9a58714d2d548f6c4757626fed054de238efe65cf7",
                    True,
                    False,
                    "all_attempted_units",
                ),
            )
            for (
                label,
                outcomes,
                exp_eval_sha,
                exp_brief_sha,
                exp_md_sha,
                exp_rec_id,
                exp_rec_raw_sha,
                exp_pos_support,
                exp_claim_restricted,
                exp_effective_pop,
            ) in cases:
                with self.subTest(case=label):
                    lines, cp = _build_chained_ledger(pol, outcomes)
                    led_p = td / f"led_{label}.jsonl"
                    cp_p = td / f"cp_{label}.json"
                    led_p.write_text("\n".join(lines) + "\n", encoding="utf-8")
                    cp_p.write_bytes(canonical_json_bytes(cp))

                    ev_j = _run_cli(
                        "evaluate", "--policy", str(pol_p), "--ledger", str(led_p),
                        "--checkpoint", str(cp_p), "--require-checkpoint", "--json",
                        env_extra=env_free,
                    )
                    ev_b = _run_cli(
                        "evaluate", "--policy", str(pol_p), "--ledger", str(led_p),
                        "--checkpoint", str(cp_p), "--require-checkpoint", "--format", "brief",
                        env_extra=env_free,
                    )
                    ev_m = _run_cli(
                        "evaluate", "--policy", str(pol_p), "--ledger", str(led_p),
                        "--checkpoint", str(cp_p), "--require-checkpoint", "--format", "md",
                        env_extra=env_free,
                    )
                    self.assertEqual(ev_j.returncode, 0, ev_j.stderr)
                    v_doc = json.loads(ev_j.stdout)
                    self.assertEqual(_canonical_sha256(v_doc), exp_eval_sha)
                    self.assertEqual(_sha256(ev_b.stdout.encode("utf-8")), exp_brief_sha)
                    self.assertEqual(_sha256(ev_m.stdout.encode("utf-8")), exp_md_sha)

                    ver_p = td / f"ver_{label}.json"
                    ver_p.write_text(ev_j.stdout, encoding="utf-8")
                    rec_p = td / f"rec_{label}.receipt"
                    exp = _run_cli(
                        "export-evidence",
                        "--verdict", str(ver_p),
                        "--policy", str(pol_p),
                        "--ledger", str(led_p),
                        "--checkpoint", str(cp_p),
                        "--observed-at", "2026-12-15T10:00:00Z",
                        "--out", str(rec_p),
                        env_extra=env_free,
                    )
                    self.assertEqual(exp.returncode, 0, exp.stderr)
                    rec_raw = rec_p.read_bytes()
                    rec_doc = json.loads(rec_raw.decode("utf-8"))
                    res = rec_doc["body"]["result"]
                    self.assertEqual(rec_doc["id"], exp_rec_id)
                    self.assertEqual(_sha256(rec_raw), exp_rec_raw_sha)
                    self.assertEqual(res["custody"], "none")
                    self.assertIs(res["advisory"], True)
                    self.assertIs(res["positive_support"], exp_pos_support)
                    self.assertIs(res["claim_restricted"], exp_claim_restricted)
                    self.assertEqual(res["declared_population"], "all_attempted_units")
                    self.assertEqual(res["effective_population"], exp_effective_pop)
                    self.assertIsNone(res["owner_decision"])
                    self.assertEqual(res["action_authority"], "none")

                    ver_ev = _run_cli(
                        "verify-evidence",
                        "--receipt", str(rec_p),
                        "--verdict", str(ver_p),
                        "--policy", str(pol_p),
                        "--ledger", str(led_p),
                        "--checkpoint", str(cp_p),
                        env_extra=env_free,
                    )
                    self.assertEqual(ver_ev.returncode, 0, ver_ev.stderr)
                    ver_ev_doc = json.loads(ver_ev.stdout)
                    self.assertIs(ver_ev_doc["verified"], True)
                    self.assertIs(ver_ev_doc["advisory"], True)
                    self.assertEqual(ver_ev_doc["custody"], "none")

    def test_estimate_free_outputs_and_error_exit_codes(self) -> None:
        env_free = {"RISKWEIR_EDITION": "free"}
        pol_path = EXAMPLES_DIR / "eval-policy.json"

        r_json = _run_cli("estimate", "--policy", str(pol_path), "--json", env_extra=env_free)
        self.assertEqual(r_json.returncode, 0, r_json.stderr)
        doc = json.loads(r_json.stdout)
        self.assertIs(doc["approximate"], True)
        self.assertIsNone(doc["owner_decision"])
        self.assertEqual(doc["action_authority"], "none")
        self.assertEqual(
            _canonical_sha256(doc),
            "sha256:f81ed7586425984023088036d31fda595f232eb1745ee44d363acc2e2987c59f",
        )

        r_brief = _run_cli(
            "estimate",
            "--theta0", "0.05", "--q", "0.01", "--alpha", "0.05",
            "--max-trials", "500", "--expected-p", "0.01", "--format", "brief",
            env_extra=env_free,
        )
        self.assertEqual(r_brief.returncode, 0, r_brief.stderr)
        self.assertEqual(
            _sha256(r_brief.stdout.encode("utf-8")),
            "sha256:02b9dfb613d45bcfb62965d0dc80c63df8382016aa9828cded36380d2b1f11a9",
        )

        r_md = _run_cli(
            "estimate",
            "--theta0", "0.05", "--q", "0.01", "--alpha", "0.05",
            "--max-trials", "500", "--expected-p", "0.01", "--format", "md",
            env_extra=env_free,
        )
        self.assertEqual(r_md.returncode, 0, r_md.stderr)
        self.assertEqual(
            _sha256(r_md.stdout.encode("utf-8")),
            "sha256:7e14bf189c14dd354200cc33c9a7e0d28b4b0826a5433d7883c64bb4fbf4a321",
        )

        r_override = _run_cli("estimate", "--policy", str(pol_path), "--alpha", "0.1", env_extra=env_free)
        self.assertEqual(r_override.returncode, 3)

    def test_ingest_and_record_event_deterministic_digests(self) -> None:
        with tempfile.TemporaryDirectory(dir=REPO_ROOT) as tmp:
            td = Path(tmp)
            pol = _char_policy(
                "char-ingest-v1",
                claim_scope="evaluable_responses_only",
                allow_entries_after_crossing=False,
            )
            pol_p = td / "pol_ing.json"
            pol_p.write_bytes(canonical_json_bytes(pol))
            lin_p = td / "lin.json"
            lin_p.write_bytes(canonical_json_bytes(_lineage_from_policy(pol)))
            inp_rows = [
                {"attempt_id": f"ing-{i:03d}", "unit_id": f"u-{i:03d}", "seed": 3000 + i, "outcome": 0}
                for i in range(1, 6)
            ]
            inp_p = td / "inp.jsonl"
            inp_p.write_text("\n".join(json.dumps(r) for r in inp_rows) + "\n", encoding="utf-8")
            led_p = td / "led_ing.jsonl"

            r_dry = _run_cli(
                "ingest", "--policy", str(pol_p), "--ledger", str(led_p), "--input", str(inp_p),
                "--adapter", "neutral", "--lineage-file", str(lin_p), "--attested-by", "char-attestor",
                "--recorded-at", "2026-12-15T00:00:00Z", "--dry-run",
            )
            self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
            self.assertFalse(led_p.exists())

            r_ing = _run_cli(
                "ingest", "--policy", str(pol_p), "--ledger", str(led_p), "--input", str(inp_p),
                "--adapter", "neutral", "--lineage-file", str(lin_p), "--attested-by", "char-attestor",
                "--recorded-at", "2026-12-15T00:00:00Z",
            )
            self.assertEqual(r_ing.returncode, 0, r_ing.stderr)
            self.assertEqual(
                _sha256(led_p.read_bytes()),
                "sha256:a4269c7e7dcedc89a7c1eec1e758e0ab20240e8d580eb581de6f3fc35d24d900",
            )

            led_inv = td / "led_inv.jsonl"
            led_inv.write_bytes(led_p.read_bytes())

            r_stop = _run_cli(
                "record-event", "--policy", str(pol_p), "--ledger", str(led_p),
                "--type", "stop", "--stop-kind", "administrative_stop", "--reason", "char admin stop",
                "--recorded-at", "2026-12-15T00:05:00Z",
            )
            self.assertEqual(r_stop.returncode, 0, r_stop.stderr)
            ev_stop = _run_cli("evaluate", "--policy", str(pol_p), "--ledger", str(led_p), "--json")
            ev_stop_b = _run_cli("evaluate", "--policy", str(pol_p), "--ledger", str(led_p), "--format", "brief")
            ev_stop_m = _run_cli("evaluate", "--policy", str(pol_p), "--ledger", str(led_p), "--format", "md")
            self.assertEqual(ev_stop.returncode, 1, ev_stop.stderr)
            self.assertEqual(
                _canonical_sha256(json.loads(ev_stop.stdout)),
                "sha256:945cc707ef9f49e01bb712a2f3277e88cdb305e202433de0db4470c06b63f671",
            )
            self.assertEqual(
                _sha256(ev_stop_b.stdout.encode("utf-8")),
                "sha256:552c64baa2b98c2b376e52356fa9ebfe233cb7dc9d67155bc309ee3d49699b7b",
            )
            self.assertEqual(
                _sha256(ev_stop_m.stdout.encode("utf-8")),
                "sha256:d0c9dd6d6477e43ae9e48d8ca4244be34c3458d635eddeb2e2f4ccb5559aed38",
            )

            r_inv = _run_cli(
                "record-event", "--policy", str(pol_p), "--ledger", str(led_inv),
                "--type", "invalidation", "--target-sequence", "1", "--target-attempt-id", "ing-001",
                "--reason", "char retro inv", "--recorded-at", "2026-12-15T00:06:00Z",
            )
            self.assertEqual(r_inv.returncode, 0, r_inv.stderr)
            ev_inv = _run_cli("evaluate", "--policy", str(pol_p), "--ledger", str(led_inv), "--json")
            self.assertEqual(ev_inv.returncode, 2, ev_inv.stderr)
            self.assertEqual(
                _canonical_sha256(json.loads(ev_inv.stdout)),
                "sha256:c727a9569654c88c12b7f4924c350b1b31a94be8af305961e3951f7a36fbd852",
            )

    def test_batch_mode_all_of_conjunctive_digests(self) -> None:
        if active_edition() not in ("pro", "enterprise"):
            self.skipTest("Pro edition not installed in Free-only distribution")

        env_pro = {"RISKWEIR_EDITION": "pro"}
        with tempfile.TemporaryDirectory(dir=REPO_ROOT) as tmp:
            td = Path(tmp)
            pol_a = _char_policy("char-scope-a", claim_scope="all_attempted_units", allow_entries_after_crossing=True)
            pol_b = _char_policy("char-scope-b", claim_scope="all_attempted_units", allow_entries_after_crossing=True)
            (td / "pol_a.json").write_bytes(canonical_json_bytes(pol_a))
            (td / "pol_b.json").write_bytes(canonical_json_bytes(pol_b))

            lines_res, cp_res = _build_chained_ledger(pol_a, [0] * 70 + [None] * 3 + [0] * 3)
            (td / "led_res.jsonl").write_text("\n".join(lines_res) + "\n", encoding="utf-8")
            (td / "cp_res.json").write_bytes(canonical_json_bytes(cp_res))

            lines_ok, cp_ok = _build_chained_ledger(pol_a, [None] * 3 + [0] * 195)
            (td / "led_ok.jsonl").write_text("\n".join(lines_ok) + "\n", encoding="utf-8")
            (td / "cp_ok.json").write_bytes(canonical_json_bytes(cp_ok))

            lines_b, cp_b = _build_chained_ledger(pol_b, [0] * 73)
            (td / "led_b.jsonl").write_text("\n".join(lines_b) + "\n", encoding="utf-8")
            (td / "cp_b.json").write_bytes(canonical_json_bytes(cp_b))

            lines_drift, cp_drift = _build_chained_ledger(
                pol_b,
                [0] * 5,
                mutate=lambda s, e: e["lineage"].__setitem__("prompt_digest", "sha256:" + "9" * 64) if s == 3 else None,
            )
            (td / "led_drift.jsonl").write_text("\n".join(lines_drift) + "\n", encoding="utf-8")
            (td / "cp_drift.json").write_bytes(canonical_json_bytes(cp_drift))

            scenarios = (
                (
                    "pass",
                    [
                        {"policy": "pol_a.json", "ledger": "led_ok.jsonl", "checkpoint": "cp_ok.json"},
                        {"policy": "pol_b.json", "ledger": "led_b.jsonl", "checkpoint": "cp_b.json"},
                    ],
                    0,
                    "soglia_superata",
                    "sha256:8270b8d14e410352481217119642edda6408c9633ab822a6bd4e3b0b88923d73",
                ),
                (
                    "scope_restricted",
                    [
                        {"policy": "pol_a.json", "ledger": "led_res.jsonl", "checkpoint": "cp_res.json"},
                        {"policy": "pol_b.json", "ledger": "led_b.jsonl", "checkpoint": "cp_b.json"},
                    ],
                    1,
                    "prosegui",
                    "sha256:07c779f6547fbdf914ee8edab142f64ff09c326373b9968f6503f285308a58dc",
                ),
                (
                    "incomparabile",
                    [
                        {"policy": "pol_a.json", "ledger": "led_ok.jsonl", "checkpoint": "cp_ok.json"},
                        {"policy": "pol_b.json", "ledger": "led_drift.jsonl", "checkpoint": "cp_drift.json"},
                    ],
                    2,
                    "incomparabile",
                    "sha256:3ae58c316757690b7eea6ae817c0c922d26acdc7bcbc1826474ec847f2799cf7",
                ),
            )
            for label, families, exp_rc, exp_verdict, exp_sha in scenarios:
                with self.subTest(scenario=label):
                    manifest_p = td / f"manifest_{label}.json"
                    manifest_p.write_bytes(
                        canonical_json_bytes(
                            {
                                "schema_version": "riskweir.batch-manifest/1",
                                "mode": "all_of",
                                "alpha_total": 0.05,
                                "allocation": "iut",
                                "families": families,
                            }
                        )
                    )
                    res = _run_cli(
                        "batch",
                        "--manifest", str(manifest_p),
                        "--require-checkpoint",
                        "--format", "json",
                        env_extra=env_pro,
                    )
                    self.assertEqual(res.returncode, exp_rc, res.stderr)
                    doc = json.loads(res.stdout)
                    self.assertEqual(doc["mode"], "all_of")
                    self.assertEqual(doc["verdict"], exp_verdict)
                    self.assertIsNone(doc["owner_decision"])
                    self.assertEqual(doc["action_authority"], "none")
                    self.assertEqual(_canonical_sha256(doc), exp_sha)

    def test_rw_e_error_codes_and_cli_tool_errors(self) -> None:
        env_free = {"RISKWEIR_EDITION": "free"}
        gated = (
            ("batch",),
            ("power-plan",),
            ("quorum",),
            ("paired",),
            ("sign-policy",),
            ("head-cas",),
            ("export-evidence", "--ssh-key", "k"),
            ("export-evidence", "--custody-record", "c.json"),
            ("verify-evidence", "--signature", "r.sig"),
            ("verify-evidence", "--custody-record", "c.json"),
        )
        for argv in gated:
            with self.subTest(gated=argv):
                res = _run_cli(*argv, env_extra=env_free)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertTrue(res.stderr.startswith("RW-E004:"), res.stderr)

        # Tool / CLI usage / invalid config errors MUST exit 3 (never 2 = incomparabile)
        tool_error_cases = (
            ("--unknown-flag",),
            ("evaluate", "--policy", "nonexistent-policy.json", "--ledger", "nonexistent.jsonl"),
            (
                "evaluate",
                "--policy", str(EXAMPLES_DIR / "eval-policy.json"),
                "--ledger", str(EXAMPLES_DIR / "runs-prosegui.jsonl"),
                "--as-of", "not-a-utc-timestamp",
            ),
            ("validate-policy", "--policy", "nonexistent-policy.json"),
        )
        for argv in tool_error_cases:
            with self.subTest(tool_error=argv):
                res = _run_cli(*argv, env_extra=env_free)
                self.assertEqual(res.returncode, 3, res.stderr)

        # Doctor under Free preserves authority invariants
        doc_res = _run_cli("doctor", "--json", env_extra=env_free)
        self.assertEqual(doc_res.returncode, 0, doc_res.stderr)
        doc = json.loads(doc_res.stdout)
        self.assertEqual(doc["edition"], "free")
        self.assertIsNone(doc["standalone"]["owner_decision"])
        self.assertEqual(doc["standalone"]["action_authority"], "none")

    def test_riskweir_core_facade_exports_and_cli_lazy_proxy(self) -> None:
        required_symbols = (
            "POLICY_SCHEMA_VERSION",
            "RUN_SCHEMA_VERSION",
            "VERDICT_SCHEMA_VERSION",
            "CHECKPOINT_SCHEMA_VERSION",
            "PolicyError",
            "LedgerIntegrityError",
            "validate_policy_dict",
            "load_policy",
            "load_checkpoint",
            "validate_checkpoint_dict",
            "evaluate_ledger",
            "incomparability_remediation",
            "summarize_exclusions",
            "render_brief",
            "render_markdown",
            "compute_rough_estimate",
            "_cmd_validate_policy",
            "_cmd_evaluate",
            "_cmd_verify",
            "_cmd_checkpoint",
            "_cmd_ingest",
            "_cmd_record_event",
            "_cmd_estimate",
            "_cmd_doctor",
        )
        for name in required_symbols:
            with self.subTest(symbol=name):
                self.assertTrue(hasattr(riskweir_core, name), f"riskweir_core missing {name}")
                self.assertIs(getattr(riskweir, name), getattr(riskweir_core, name))


if __name__ == "__main__":
    unittest.main()
