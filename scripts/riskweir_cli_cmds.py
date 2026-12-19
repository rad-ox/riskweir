"""Riskweir Free CLI command handlers and rough pre-run estimate calculator."""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import sys
from typing import Any

from eprocess import (
    DuplicateKeyError,
    EProcessSpec,
    GENESIS_PREV_HASH,
    RiskweirMathError,
    canonical_digest,
    canonical_json_bytes,
    compute_entry_hash,
    loads_strict_json,
    p_star_budget_explanation,
)
from riskweir import EXIT_INCOMPARABILE, EXIT_PROSEGUI, EXIT_SOGLIA_SUPERATA, EXIT_TOOL_ERROR
from riskweir_editions import doctor_report
from riskweir_ingest import (
    _build_chained_trial_lines,
    _locked_ledger,
    _parse_ingest_records,
    _utc_now_iso,
)
from riskweir_ledger import evaluate_ledger
from riskweir_policy import (
    CHECKPOINT_SCHEMA_VERSION,
    PolicyError,
    RUN_SCHEMA_VERSION,
    VERDICT_SCHEMA_VERSION,
    _is_valid_utc_timestamp,
    load_checkpoint,
    load_policy,
)
from riskweir_render import render_brief, render_markdown

def _cmd_validate_policy(args: argparse.Namespace) -> int:
    try:
        policy, digest, spec = load_policy(Path(args.policy))
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    budget_note = p_star_budget_explanation(spec, max_trials=policy["stop_rules"]["max_trials"])
    out = {
        "schema_version": "riskweir.policy-validation/1",
        "valid": True,
        "family_id": policy["family_id"],
        "policy_digest": digest,
        "e_process": spec.assumptions_record(),
        "p_star_budget_explanation": budget_note,
    }
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        p_star = spec.zero_drift_failure_rate
        print(f"valid: true | family={policy['family_id']} | digest={digest}")
        print(
            f"rule={spec.rule_id} | theta0={spec.null_threshold} | q={spec.alternative_q} | "
            f"alpha={spec.alpha} | 1/alpha={spec.threshold_e:.6g} | min_zero_failure_trials={spec.min_zero_failure_trials}"
        )
        print(
            f"calibration: zero_drift_p*={p_star:.4f} ({p_star * 100:.2f}%) | "
            f"negative_drift_H1_band=[{p_star:.4f}, {spec.null_threshold:.4f}) | "
            f"approx_E[tau|p=q]={spec.expected_trials_at_q_approx:.1f}"
        )
        print(f"budget_guidance: {budget_note}")
    return 0


def _cmd_evaluate(args: argparse.Namespace) -> int:
    try:
        policy, digest, spec = load_policy(Path(args.policy))
        cp = load_checkpoint(Path(args.checkpoint)) if args.checkpoint else None
        ledger_path = Path(args.ledger)
        if not ledger_path.exists():
            raise PolicyError(f"ledger file does not exist: {ledger_path}")
        raw_ledger = ledger_path.read_text(encoding="utf-8")
        as_of = getattr(args, "as_of", None)
        if as_of is not None and not _is_valid_utc_timestamp(as_of):
            raise PolicyError(f"--as-of must be a valid UTC RFC3339 Z timestamp: {as_of!r}")
    except (PolicyError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    lines = raw_ledger.splitlines() if raw_ledger != "" else []
    verdict_doc = evaluate_ledger(
        policy,
        digest,
        spec,
        lines,
        checkpoint=cp,
        require_checkpoint=bool(args.require_checkpoint),
        as_of=as_of,
    )

    fmt = "json" if args.json else args.format
    if fmt == "json":
        print(json.dumps(verdict_doc, indent=2, sort_keys=True, ensure_ascii=False))
    elif fmt == "brief":
        sys.stdout.write(render_brief(verdict_doc))
    elif fmt == "md":
        sys.stdout.write(render_markdown(verdict_doc))
    elif fmt == "both":
        print(json.dumps(verdict_doc, indent=2, sort_keys=True, ensure_ascii=False))
        print("\n---\n")
        sys.stdout.write(render_markdown(verdict_doc))
    else:
        print(f"error: unsupported format {fmt!r}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    v = verdict_doc["verdict"]
    if v == "soglia_superata":
        return EXIT_SOGLIA_SUPERATA
    if v == "prosegui":
        return EXIT_PROSEGUI
    return EXIT_INCOMPARABILE


def _cmd_verify(args: argparse.Namespace) -> int:
    """Recompute verdict from (policy, ledger, checkpoint) and verify exact parity with a saved verdict JSON."""
    try:
        policy, digest, spec = load_policy(Path(args.policy))
        cp = load_checkpoint(Path(args.checkpoint)) if args.checkpoint else None
        ledger_path = Path(args.ledger)
        if not ledger_path.exists():
            raise PolicyError(f"ledger file does not exist: {ledger_path}")
        raw_ledger = ledger_path.read_text(encoding="utf-8")
        verdict_path = Path(args.verdict)
        if not verdict_path.exists():
            raise PolicyError(f"verdict file does not exist: {verdict_path}")
        saved_doc = loads_strict_json(verdict_path.read_text(encoding="utf-8"))
        if not isinstance(saved_doc, dict) or saved_doc.get("schema_version") != VERDICT_SCHEMA_VERSION:
            raise PolicyError(f"verdict file does not have schema_version {VERDICT_SCHEMA_VERSION!r}")
        as_of = getattr(args, "as_of", None)
        if as_of is not None and not _is_valid_utc_timestamp(as_of):
            raise PolicyError(f"--as-of must be a valid UTC RFC3339 Z timestamp: {as_of!r}")
    except (PolicyError, DuplicateKeyError, json.JSONDecodeError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    lines = raw_ledger.splitlines() if raw_ledger != "" else []
    recomputed = evaluate_ledger(
        policy,
        digest,
        spec,
        lines,
        checkpoint=cp,
        require_checkpoint=bool(args.require_checkpoint),
        as_of=as_of,
    )

    saved_bytes = canonical_json_bytes(saved_doc)
    recomp_bytes = canonical_json_bytes(recomputed)
    matched = saved_bytes == recomp_bytes

    mismatched_fields: list[str] = []
    if not matched:
        all_keys = sorted(set(saved_doc.keys()) | set(recomputed.keys()))
        for k in all_keys:
            if saved_doc.get(k) != recomputed.get(k):
                mismatched_fields.append(k)

    result = {
        "schema_version": "riskweir.verify-result/1",
        "verified": matched,
        "family_id": policy["family_id"],
        "policy_digest": digest,
        "saved_verdict": saved_doc.get("verdict"),
        "recomputed_verdict": recomputed["verdict"],
        "saved_digest": canonical_digest(saved_doc),
        "recomputed_digest": canonical_digest(recomputed),
        "mismatched_fields": mismatched_fields,
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        status = "VERIFIED" if matched else "MISMATCH"
        print(
            f"verify: {status} | family={policy['family_id']} | "
            f"saved={saved_doc.get('verdict')} | recomputed={recomputed['verdict']}"
        )
        if mismatched_fields:
            print(f"mismatched_fields: {', '.join(mismatched_fields)}")
    return 0 if matched else EXIT_INCOMPARABILE


def _cmd_checkpoint(args: argparse.Namespace) -> int:
    try:
        policy, digest, spec = load_policy(Path(args.policy))
        ledger_path = Path(args.ledger)
        if not ledger_path.exists():
            raise PolicyError(f"ledger file does not exist: {ledger_path}")
        raw_ledger = ledger_path.read_text(encoding="utf-8")
    except (PolicyError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    lines = raw_ledger.splitlines() if raw_ledger != "" else []
    verdict_doc = evaluate_ledger(policy, digest, spec, lines)

    # Checkpoint requires a cryptographically intact chain bound to this policy/family,
    # even when the verdict is `incomparabile` (e.g. after appending a retroactive invalidation),
    # so operators can anchor revocation heads and prevent rollback to older positive checkpoints.
    structural_errors = [
        d["code"]
        for d in verdict_doc["diagnostics"]
        if d["severity"] == "error"
        and d["code"]
        in {
            "blank_ledger_line",
            "duplicate_json_key",
            "malformed_json",
            "invalid_entry_type",
            "invalid_schema_version",
            "family_id_mismatch",
            "policy_digest_mismatch",
            "sequence_order_violation",
            "invalid_prev_hash",
            "hash_chain_broken",
            "invalid_entry_hash",
            "entry_hash_tampered",
        }
    ]
    if not verdict_doc["ledger"]["chain_valid"] or structural_errors:
        print(
            f"error: cannot emit checkpoint for structurally corrupted ledger ({', '.join(sorted(set(structural_errors))[:5])})",
            file=sys.stderr,
        )
        return EXIT_INCOMPARABILE

    cp_doc = {
        "schema_version": CHECKPOINT_SCHEMA_VERSION,
        "family_id": policy["family_id"],
        "policy_digest": digest,
        "sequence": verdict_doc["ledger"]["head_sequence"],
        "entry_hash": verdict_doc["ledger"]["head_hash"],
    }
    print(json.dumps(cp_doc, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    try:
        policy, digest, spec = load_policy(Path(args.policy))
        ledger_path = Path(args.ledger)
        input_path = Path(args.input)
        if not input_path.exists():
            raise PolicyError(f"input file does not exist: {input_path}")

        default_lineage = None
        if args.lineage_file:
            default_lineage = loads_strict_json(Path(args.lineage_file).read_text(encoding="utf-8"))

        default_attestation = None
        if args.attested_by:
            default_attestation = {
                "status": args.protocol_status,
                "attested_by": args.attested_by,
                "sampling_plan_id": policy["lineage_pin"]["sampling_plan"]["plan_id"],
            }

        recorded_at = args.recorded_at or _utc_now_iso()
        if not _is_valid_utc_timestamp(recorded_at):
            raise PolicyError(f"recorded_at must be a valid UTC RFC3339 Z timestamp: {recorded_at!r}")

        records = _parse_ingest_records(
            input_path,
            args.adapter,
            policy=policy,
            default_lineage=default_lineage,
            default_attestation=default_attestation,
            recorded_at=recorded_at,
            seed_field=args.seed_field,
            unit_id_field=args.unit_id_field,
            attempt_id_field=args.attempt_id_field,
            batch_id=args.batch_id,
            scorer_id=args.scorer_id,
        )
    except (PolicyError, DuplicateKeyError, json.JSONDecodeError, KeyError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    dry_run = bool(args.dry_run)
    allow_incomp = bool(args.allow_incomparabile)

    if dry_run and not ledger_path.exists():
        existing_lines: list[str] = []
        seq, prev_hash = 0, GENESIS_PREV_HASH
        new_lines, seq, prev_hash = _build_chained_trial_lines(
            records, policy=policy, digest=digest, start_seq=seq, start_prev_hash=prev_hash
        )
        projected = evaluate_ledger(policy, digest, spec, existing_lines + new_lines)
        if projected["verdict"] == "incomparabile" and not allow_incomp:
            errs = [d["code"] for d in projected["diagnostics"] if d["severity"] == "error"]
            print(
                f"error: dry-run batch rejected before write (would make ledger incomparabile: {', '.join(errs[:5])})",
                file=sys.stderr,
            )
            return EXIT_INCOMPARABILE
        print(
            json.dumps(
                {
                    "schema_version": "riskweir.ingest-result/1",
                    "dry_run": True,
                    "family_id": policy["family_id"],
                    "policy_digest": digest,
                    "appended": len(new_lines),
                    "projected_verdict": projected["verdict"],
                    "head_sequence": seq,
                    "head_hash": prev_hash,
                },
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
        )
        return 0

    with _locked_ledger(ledger_path, create=not dry_run) as fh:
        raw_existing = fh.read()
        existing_lines = raw_existing.splitlines() if raw_existing != "" else []
        if existing_lines:
            cur_verdict = evaluate_ledger(policy, digest, spec, existing_lines)
            if not cur_verdict["ledger"]["chain_valid"]:
                print("error: refusing to append to ledger with broken hash chain", file=sys.stderr)
                return EXIT_INCOMPARABILE
            if cur_verdict["verdict"] == "incomparabile" and not allow_incomp:
                errs = [d["code"] for d in cur_verdict["diagnostics"] if d["severity"] == "error"]
                print(
                    f"error: refusing to append to incomparable ledger ({', '.join(errs[:5])})",
                    file=sys.stderr,
                )
                return EXIT_INCOMPARABILE
            if cur_verdict["stopping"]["closed"]:
                stop_reason = cur_verdict["stopping"]["stop_reason"]
                if stop_reason != "threshold_crossed" or not policy["stop_rules"]["allow_entries_after_crossing"]:
                    print(
                        f"error: refusing to append to closed family (stop_reason={stop_reason})",
                        file=sys.stderr,
                    )
                    return EXIT_INCOMPARABILE
            seq = cur_verdict["ledger"]["head_sequence"]
            prev_hash = cur_verdict["ledger"]["head_hash"]
        else:
            seq, prev_hash = 0, GENESIS_PREV_HASH

        new_lines, seq, prev_hash = _build_chained_trial_lines(
            records, policy=policy, digest=digest, start_seq=seq, start_prev_hash=prev_hash
        )

        # Transactional pre-validation: reject invalid batches BEFORE appending a single byte.
        projected = evaluate_ledger(policy, digest, spec, existing_lines + new_lines)
        if projected["verdict"] == "incomparabile" and not allow_incomp:
            errs = [d["code"] for d in projected["diagnostics"] if d["severity"] == "error"]
            print(
                f"error: batch rejected before write to avoid poisoning ledger ({', '.join(errs[:5])})",
                file=sys.stderr,
            )
            return EXIT_INCOMPARABILE

        if not dry_run and new_lines:
            fh.seek(0, os.SEEK_END)
            for line in new_lines:
                fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    summary: dict[str, Any] = {
        "schema_version": "riskweir.ingest-result/1",
        "family_id": policy["family_id"],
        "policy_digest": digest,
        "appended": len(new_lines),
        "projected_verdict": projected["verdict"],
        "head_sequence": seq,
        "head_hash": prev_hash,
    }
    if dry_run:
        summary["dry_run"] = True
    print(json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def _cmd_record_event(args: argparse.Namespace) -> int:
    try:
        policy, digest, spec = load_policy(Path(args.policy))
        ledger_path = Path(args.ledger)
        recorded_at = args.recorded_at or _utc_now_iso()
        if not _is_valid_utc_timestamp(recorded_at):
            raise PolicyError(f"recorded_at must be a valid UTC RFC3339 Z timestamp: {recorded_at!r}")
        if args.event_type == "stop":
            if not args.stop_kind or not args.reason:
                raise PolicyError("--stop-kind and --reason are required for stop events")
        else:
            if args.target_sequence is None or not args.target_attempt_id or not args.reason:
                raise PolicyError(
                    "--target-sequence, --target-attempt-id, and --reason are required for invalidation events"
                )
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    with _locked_ledger(ledger_path, create=True) as fh:
        raw_existing = fh.read()
        existing_lines = raw_existing.splitlines() if raw_existing != "" else []

        if existing_lines:
            vdoc = evaluate_ledger(policy, digest, spec, existing_lines)
            if not vdoc["ledger"]["chain_valid"]:
                print("error: refusing to append event to ledger with broken hash chain", file=sys.stderr)
                return EXIT_INCOMPARABILE
            seq = vdoc["ledger"]["head_sequence"]
            prev_hash = vdoc["ledger"]["head_hash"]
        else:
            vdoc = evaluate_ledger(policy, digest, spec, [])
            seq, prev_hash = 0, GENESIS_PREV_HASH

        if args.event_type == "stop":
            if vdoc["verdict"] == "soglia_superata" or vdoc["stopping"]["closed"]:
                print(
                    f"error: refusing to append stop event to already closed/crossed family "
                    f"(verdict={vdoc['verdict']}, stop_reason={vdoc['stopping']['stop_reason']})",
                    file=sys.stderr,
                )
                return EXIT_INCOMPARABILE
            entry: dict[str, Any] = {
                "schema_version": RUN_SCHEMA_VERSION,
                "entry_type": "stop",
                "family_id": policy["family_id"],
                "policy_digest": digest,
                "sequence": seq + 1,
                "recorded_at": recorded_at,
                "prev_hash": prev_hash,
                "stop_kind": args.stop_kind,
                "stop_reason": args.reason,
            }
        else:
            # Verify referenced trial exists and matches attempt_id BEFORE writing.
            t_seq = args.target_sequence
            if t_seq < 1 or t_seq > len(existing_lines):
                print(
                    f"error: invalidation target_sequence {t_seq} out of range (1..{len(existing_lines)})",
                    file=sys.stderr,
                )
                return EXIT_TOOL_ERROR
            target_obj = loads_strict_json(existing_lines[t_seq - 1])
            if target_obj.get("entry_type") != "trial" or target_obj.get("attempt_id") != args.target_attempt_id:
                print(
                    f"error: target_sequence {t_seq} does not match trial attempt_id {args.target_attempt_id!r}",
                    file=sys.stderr,
                )
                return EXIT_TOOL_ERROR
            entry = {
                "schema_version": RUN_SCHEMA_VERSION,
                "entry_type": "invalidation",
                "family_id": policy["family_id"],
                "policy_digest": digest,
                "sequence": seq + 1,
                "recorded_at": recorded_at,
                "prev_hash": prev_hash,
                "target_sequence": t_seq,
                "target_attempt_id": args.target_attempt_id,
                "invalidation_reason": args.reason,
            }

        entry_hash = compute_entry_hash(entry)
        entry["entry_hash"] = entry_hash
        fh.seek(0, os.SEEK_END)
        fh.write(canonical_json_bytes(entry).decode("utf-8") + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    print(
        json.dumps(
            {
                "schema_version": "riskweir.event-result/1",
                "entry_type": args.event_type,
                "sequence": seq + 1,
                "entry_hash": entry_hash,
            },
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
    )
    return 0


def _normal_cdf(z: float) -> float:
    return 0.5 * math.erfc(-z / math.sqrt(2.0))


def _log_normal_cdf(z: float) -> float:
    if z >= -35.0:
        val = _normal_cdf(z)
        return math.log(val) if val > 0.0 else float("-inf")
    return -0.5 * z * z - math.log(-z * math.sqrt(2.0 * math.pi))


def _rough_brownian_crossing_prob(spec: EProcessSpec, expected_p: float, max_trials: int) -> float:
    """Fast analytical Brownian/Inverse-Gaussian first-passage rough preview (Free)."""
    if max_trials < spec.min_zero_failure_trials:
        return 0.0
    if expected_p <= 0.0:
        return 1.0
    if expected_p >= 1.0:
        return 0.0
    d0 = spec.log_factor_success
    d1 = spec.log_factor_failure
    mu = (1.0 - expected_p) * d0 + expected_p * d1
    sigma = math.sqrt(expected_p * (1.0 - expected_p)) * (d0 - d1)
    if sigma <= 0.0:
        return 1.0 if mu * max_trials >= spec.log_threshold else 0.0
    b = spec.log_threshold
    s = sigma * math.sqrt(max_trials)
    term1 = _normal_cdf((mu * max_trials - b) / s)
    log_term2 = (2.0 * mu * b) / (sigma * sigma) + _log_normal_cdf((-mu * max_trials - b) / s)
    term2 = math.exp(log_term2) if log_term2 > -700.0 else 0.0
    prob = max(0.0, min(1.0, term1 + term2))
    if expected_p >= spec.null_threshold:
        prob = min(prob, spec.alpha)
    return prob


def compute_rough_estimate(
    spec: EProcessSpec,
    *,
    max_trials: int,
    expected_p: float,
    policy_digest: str | None = None,
    family_id: str | None = None,
) -> dict[str, Any]:
    """Compute a Free rough pre-run preview of required units and inconclusive probability."""
    if isinstance(max_trials, bool) or not isinstance(max_trials, int) or max_trials < 1:
        raise PolicyError("max_trials must be a positive integer")
    if isinstance(expected_p, bool) or not isinstance(expected_p, (int, float)) or not math.isfinite(float(expected_p)):
        raise PolicyError("expected_p must be a finite number in [0, 1]")
    p = float(expected_p)
    if not (0.0 <= p <= 1.0):
        raise PolicyError("expected_p must lie in [0, 1]")

    d0 = spec.log_factor_success
    d1 = spec.log_factor_failure
    drift = (1.0 - p) * d0 + p * d1
    min_zero = spec.min_zero_failure_trials
    est_trials: int | None = max(min_zero, math.ceil(spec.log_threshold / drift)) if drift > 0.0 else None
    cross_prob = _rough_brownian_crossing_prob(spec, p, max_trials)
    inconclusive_prob = max(0.0, min(1.0, 1.0 - cross_prob))
    p_star = spec.zero_drift_failure_rate

    return {
        "schema_version": "riskweir.estimate/1",
        "owner_decision": None,
        "action_authority": "none",
        "approximate": True,
        "method": "rough_wald_brownian_preview",
        "family_id": family_id,
        "policy_digest": policy_digest,
        "rule_id": spec.rule_id,
        "theta0": spec.null_threshold,
        "q": spec.alternative_q,
        "alpha": spec.alpha,
        "max_trials": max_trials,
        "expected_p": p,
        "min_zero_failure_trials": min_zero,
        "estimated_trials_to_cross": est_trials,
        "zero_drift_failure_rate": p_star,
        "expected_log_e_drift_per_trial": drift,
        "in_negative_drift_h1_band": p_star <= p < spec.null_threshold,
        "estimated_crossing_probability": cross_prob,
        "estimated_inconclusive_probability": inconclusive_prob,
        "budget_note": p_star_budget_explanation(spec, max_trials=max_trials),
        "pro_upgrade_note": (
            "Rough Free pre-run preview only (ignores futility bounds, cost-per-trial, and grid/mixture sensitivity). "
            "Use Riskweir Pro 'power-plan' for exact absorbing-state dynamic programming."
        ),
    }


def _cmd_estimate(args: argparse.Namespace) -> int:
    try:
        overrides = (args.theta0, args.q, args.alpha)
        if args.policy:
            if any(v is not None for v in overrides):
                raise PolicyError("policy parameters cannot be overridden; omit --theta0/--q/--alpha when using --policy")
            policy, digest, spec = load_policy(Path(args.policy))
            pinned_max = policy["stop_rules"]["max_trials"]
            if pinned_max is not None and args.max_trials not in (None, pinned_max):
                raise PolicyError("--max-trials must match the pinned policy max_trials")
            horizon = pinned_max if pinned_max is not None else args.max_trials
            family_id = policy["family_id"]
        else:
            if any(v is None for v in overrides):
                raise PolicyError("provide --policy or all of --theta0, --q, --alpha, and --max-trials")
            spec = EProcessSpec(args.theta0, args.q, args.alpha)
            horizon = args.max_trials
            digest = None
            family_id = None
        if horizon is None:
            raise PolicyError("--max-trials is required when policy has no pinned max_trials")
        expected_p = spec.alternative_q if args.expected_p is None else args.expected_p
        doc = compute_rough_estimate(
            spec,
            max_trials=horizon,
            expected_p=expected_p,
            policy_digest=digest,
            family_id=family_id,
        )
    except (PolicyError, RiskweirMathError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    fmt = "json" if args.json else args.format
    if fmt == "json":
        print(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False))
    elif fmt == "brief":
        est_s = str(doc["estimated_trials_to_cross"]) if doc["estimated_trials_to_cross"] is not None else "n/a (non-positive drift)"
        print(
            f"riskweir estimate (rough Free preview) | theta0={doc['theta0']} q={doc['q']} alpha={doc['alpha']} "
            f"max_trials={doc['max_trials']} expected_p={doc['expected_p']}"
        )
        print(
            f"units_required: min_zero_failure={doc['min_zero_failure_trials']} | "
            f"rough_expected_trials={est_s} | zero_drift_p*={doc['zero_drift_failure_rate']:.4f}"
        )
        print(
            f"rough_probabilities: P(inconclusive)<={doc['estimated_inconclusive_probability']:.4f} "
            f"(~{doc['estimated_inconclusive_probability'] * 100:.1f}%) | "
            f"P(cross)~={doc['estimated_crossing_probability']:.4f} | owner_decision=null | action_authority=none"
        )
    else:
        est_s = str(doc["estimated_trials_to_cross"]) if doc["estimated_trials_to_cross"] is not None else "n/a (non-positive drift)"
        print("# Riskweir Pre-Run Estimate (Rough Free Preview)")
        print("")
        print(f"- **Rule:** `{doc['rule_id']}` ($\\theta_0={doc['theta0']}$, $q={doc['q']}$, $\\alpha={doc['alpha']}$, horizon $T={doc['max_trials']}$, expected $p={doc['expected_p']}$)")
        print(f"- **Minimum zero-failure units:** `{doc['min_zero_failure_trials']}`")
        print(f"- **Rough expected trials to cross (Wald):** `{est_s}`")
        print(f"- **Zero-drift break-even $p^*$:** `{doc['zero_drift_failure_rate']:.4f}`")
        print(f"- **Estimated inconclusive probability within $T={doc['max_trials']}$:** `{doc['estimated_inconclusive_probability']:.4f}` (~{doc['estimated_inconclusive_probability'] * 100:.1f}%)")
        print(f"- **Estimated crossing probability within $T={doc['max_trials']}$:** `{doc['estimated_crossing_probability']:.4f}` (~{doc['estimated_crossing_probability'] * 100:.1f}%)")
        print(f"- **Authority:** `owner_decision: null`, `action_authority: \"none\"`")
        print(f"- **Note:** {doc['pro_upgrade_note']}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = doctor_report()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(
            f"riskweir {report['version']} ({report['edition']}) | "
            f"python={report['python']['version']} | requires_drift=false"
        )
        print("capabilities: " + ", ".join(report["capabilities"]))
    return 0
