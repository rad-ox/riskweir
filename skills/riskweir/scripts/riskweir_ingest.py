"""Riskweir ledger locking, runner adapter parsing, and chained trial builders (Free core)."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
from pathlib import Path
from typing import Any, Iterator

from eprocess import (
    DuplicateKeyError,
    canonical_json_bytes,
    compute_entry_hash,
    loads_strict_json,
)
from riskweir_policy import (
    PolicyError,
    RUN_SCHEMA_VERSION,
    _apply_observation_policy,
    _classify_error_origin,
    _effective_deadline_action,
    _is_strict_number,
    _is_valid_utc_timestamp,
    _parse_utc_timestamp,
)

def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def _locked_ledger(ledger_path: Path, *, create: bool = True) -> Iterator[Any]:
    """Acquire an exclusive OS advisory lock on the ledger file for atomic read-validate-append."""
    if create:
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        fh = ledger_path.open("a+", encoding="utf-8")
    else:
        fh = ledger_path.open("r", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        fh.seek(0)
        yield fh
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


def _extract_dotted(obj: Any, path: str) -> Any:
    """Resolve a dotted field path inside nested dicts; return None if absent."""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _first_present(obj: dict[str, Any], candidates: tuple[str, ...], explicit: str | None = None) -> Any:
    if explicit:
        return _extract_dotted(obj, explicit)
    for path in candidates:
        val = _extract_dotted(obj, path)
        if val is not None:
            return val
    return None


def _apply_ingest_deadline(
    *,
    outcome: int | None,
    unobs: str | None,
    origin: str,
    recorded_at: str,
    dispatched_at: str | None,
    elapsed_seconds: float | None,
    policy: dict[str, Any],
) -> tuple[int | None, str | None, str]:
    sp = policy["lineage_pin"]["sampling_plan"]
    attempt_dl = sp.get("attempt_deadline_seconds")
    manifest_dl = sp.get("manifest_deadline_at")
    if attempt_dl is None and manifest_dl is None:
        return outcome, unobs, origin

    computed_elapsed = elapsed_seconds
    if computed_elapsed is None and dispatched_at is not None and _is_valid_utc_timestamp(dispatched_at):
        computed_elapsed = (_parse_utc_timestamp(recorded_at) - _parse_utc_timestamp(dispatched_at)).total_seconds()

    expired = False
    reason = "attempt_deadline_expired"
    if attempt_dl is not None and computed_elapsed is not None and computed_elapsed > float(attempt_dl):
        expired = True
        reason = f"attempt_deadline_expired:{computed_elapsed:.3f}s>{attempt_dl}s"
    if manifest_dl is not None and _parse_utc_timestamp(recorded_at) > _parse_utc_timestamp(manifest_dl):
        expired = True
        reason = f"manifest_deadline_expired:{recorded_at}>{manifest_dl}"

    if not expired:
        return outcome, unobs, origin

    action = _effective_deadline_action(policy)
    if action == "failure":
        return 1, None, "timeout"
    return None, (unobs or reason), "timeout"


def _extract_timing(obj: dict[str, Any]) -> tuple[str | None, float | None]:
    dispatched = _first_present(obj, ("dispatched_at", "metadata.dispatched_at", "started_at"))
    if dispatched is not None and not _is_valid_utc_timestamp(dispatched):
        raise PolicyError(f"invalid dispatched_at timestamp: {dispatched!r}")
    elapsed = _first_present(obj, ("elapsed_seconds", "metadata.elapsed_seconds", "duration", "call.duration"))
    if elapsed is None:
        latency_ms = _first_present(obj, ("latencyMs", "latency_ms", "metadata.latency_ms"))
        if latency_ms is not None:
            if not _is_strict_number(latency_ms) or float(latency_ms) < 0.0:
                raise PolicyError(f"invalid latencyMs: {latency_ms!r}")
            elapsed = float(latency_ms) / 1000.0
    elif not _is_strict_number(elapsed) or float(elapsed) < 0.0:
        raise PolicyError(f"invalid elapsed_seconds/duration: {elapsed!r}")
    else:
        elapsed = float(elapsed)
    return dispatched, elapsed


def _parse_ingest_records(
    input_path: Path,
    adapter: str,
    *,
    policy: dict[str, Any],
    default_lineage: dict[str, Any] | None,
    default_attestation: dict[str, Any] | None,
    recorded_at: str,
    seed_field: str | None = None,
    unit_id_field: str | None = None,
    attempt_id_field: str | None = None,
    batch_id: str | None = None,
    scorer_id: str | None = None,
) -> list[dict[str, Any]]:
    raw = input_path.read_text(encoding="utf-8")
    records: list[dict[str, Any]] = []
    obs_policy = policy.get("observation_policy")
    manifest = policy["lineage_pin"]["sampling_plan"].get("assignment_manifest")
    manifest_index = {uid: i for i, uid in enumerate(manifest)} if manifest else None

    if adapter == "neutral":
        for idx, line in enumerate(raw.splitlines(), start=1):
            if not line.strip():
                continue
            item = loads_strict_json(line)
            if not isinstance(item, dict):
                raise PolicyError(f"neutral input line {idx} must be a JSON object")
            for req in ("attempt_id", "unit_id", "seed", "outcome"):
                if req not in item:
                    raise PolicyError(f"neutral input line {idx} missing required field {req!r}")
            lineage = item.get("lineage", default_lineage)
            attest = item.get("protocol_attestation", default_attestation)
            if lineage is None:
                raise PolicyError(f"neutral input line {idx} missing lineage (provide in row or --lineage-file)")
            if attest is None:
                raise PolicyError(
                    f"neutral input line {idx} missing protocol_attestation (provide in row or --attested-by)"
                )
            rec_ts = item.get("recorded_at", recorded_at)
            if not _is_valid_utc_timestamp(rec_ts):
                raise PolicyError(f"neutral input line {idx} has invalid recorded_at: {rec_ts!r}")
            dispatched_at, elapsed_seconds = _extract_timing(item)
            raw_out = item["outcome"]
            raw_unobs = item.get("unobservable_reason")
            explicit_origin = item.get("outcome_origin", item.get("error_kind"))
            if raw_out is None:
                origin = _classify_error_origin(raw_unobs, explicit_origin)
                outcome, unobs, origin = _apply_observation_policy(origin, raw_unobs, obs_policy, None)
            elif explicit_origin in ("timeout", "runner_error", "scorer_error"):
                outcome, unobs, origin = _apply_observation_policy(
                    explicit_origin, raw_unobs or explicit_origin, obs_policy, raw_out
                )
            else:
                outcome, unobs, origin = raw_out, raw_unobs, (explicit_origin or "model_evaluation")
            outcome, unobs, origin = _apply_ingest_deadline(
                outcome=outcome,
                unobs=unobs,
                origin=origin,
                recorded_at=rec_ts,
                dispatched_at=dispatched_at,
                elapsed_seconds=elapsed_seconds,
                policy=policy,
            )
            uid_s = str(item["unit_id"])
            records.append(
                {
                    "attempt_id": item["attempt_id"],
                    "unit_id": item["unit_id"],
                    "seed": item["seed"],
                    "cluster_id": item.get("cluster_id"),
                    "outcome": outcome,
                    "unobservable_reason": unobs,
                    "outcome_origin": origin,
                    "assigned_index": (
                        item["assigned_index"]
                        if "assigned_index" in item
                        else (manifest_index.get(uid_s) if manifest_index is not None else None)
                    ),
                    "dispatched_at": dispatched_at,
                    "elapsed_seconds": elapsed_seconds,
                    "lineage": lineage,
                    "protocol_attestation": attest,
                    "recorded_at": rec_ts,
                    "source_adapter": "neutral",
                }
            )
        return records

    doc = loads_strict_json(raw)
    if default_lineage is None or default_attestation is None:
        raise PolicyError(
            f"adapter {adapter!r} requires explicit --lineage-file and --attested-by (fail-closed; never inferred)"
        )

    if adapter == "promptfoo":
        results = doc.get("results", {}).get("results") if isinstance(doc, dict) else None
        if not isinstance(results, list):
            raise PolicyError("promptfoo JSON must contain results.results list")
        for idx, row in enumerate(results, start=1):
            if not isinstance(row, dict):
                raise PolicyError(f"promptfoo record #{idx} must be a JSON object")
            seed = _first_present(row, ("seed", "testCase.metadata.seed", "metadata.seed", "vars.seed"), seed_field)
            if seed is None:
                raise PolicyError(
                    f"promptfoo record #{idx} missing explicit seed (fail-closed; provide in runner export or --seed-field)"
                )
            unit_val = _first_present(row, ("unit_id", "testCase.metadata.unit_id", "metadata.unit_id", "id"), unit_id_field)
            if unit_val is None or str(unit_val) == "":
                raise PolicyError(
                    f"promptfoo record #{idx} missing unique unit_id (testIdx is not used because it resets across batches; provide id/unit_id or --unit-id-field)"
                )
            unit_id = str(unit_val)
            att_val = _first_present(row, ("attempt_id", "id"), attempt_id_field)
            if att_val is None or str(att_val) == "":
                raise PolicyError(
                    f"promptfoo record #{idx} missing attempt_id/id (provide in export or --attempt-id-field)"
                )
            attempt_id = f"{batch_id}:{att_val}" if batch_id else str(att_val)
            cluster_id = _first_present(row, ("cluster_id", "testCase.metadata.cluster_id", "metadata.cluster_id"))
            dispatched_at, elapsed_seconds = _extract_timing(row)
            grading_err = _extract_dotted(row, "gradingResult.error")
            if row.get("error"):
                err_text = str(row["error"])
                origin = _classify_error_origin(err_text, row.get("error_kind"))
                legacy_out = (0 if row["success"] else 1) if isinstance(row.get("success"), bool) else None
                outcome, unobs, origin = _apply_observation_policy(origin, err_text, obs_policy, legacy_out)
            elif grading_err:
                err_text = str(grading_err)
                legacy_out = (0 if row["success"] else 1) if isinstance(row.get("success"), bool) else None
                outcome, unobs, origin = _apply_observation_policy("scorer_error", err_text, obs_policy, legacy_out)
            elif isinstance(row.get("success"), bool):
                outcome = 0 if row["success"] else 1
                unobs = None
                origin = "model_evaluation"
            else:
                outcome, unobs, origin = _apply_observation_policy(
                    "scorer_error", "promptfoo_missing_boolean_success", obs_policy, None
                )
            outcome, unobs, origin = _apply_ingest_deadline(
                outcome=outcome,
                unobs=unobs,
                origin=origin,
                recorded_at=recorded_at,
                dispatched_at=dispatched_at,
                elapsed_seconds=elapsed_seconds,
                policy=policy,
            )
            records.append(
                {
                    "attempt_id": attempt_id,
                    "unit_id": unit_id,
                    "seed": seed,
                    "cluster_id": cluster_id,
                    "outcome": outcome,
                    "unobservable_reason": unobs,
                    "outcome_origin": origin,
                    "assigned_index": manifest_index.get(unit_id) if manifest_index is not None else None,
                    "dispatched_at": dispatched_at,
                    "elapsed_seconds": elapsed_seconds,
                    "lineage": default_lineage,
                    "protocol_attestation": default_attestation,
                    "recorded_at": recorded_at,
                    "source_adapter": "promptfoo",
                }
            )
        return records

    if adapter == "inspect":
        samples = doc.get("samples") if isinstance(doc, dict) else None
        if not isinstance(samples, list):
            raise PolicyError("inspect JSON must contain samples list")
        pinned_scorer = policy["lineage_pin"]["scorer_id"]
        target_scorer = scorer_id or pinned_scorer
        if target_scorer != pinned_scorer:
            raise PolicyError(
                f"inspect --scorer-id {target_scorer!r} does not match policy lineage_pin.scorer_id {pinned_scorer!r}"
            )
        for idx, sample in enumerate(samples, start=1):
            if not isinstance(sample, dict):
                raise PolicyError(f"inspect sample #{idx} must be a JSON object")
            seed = _first_present(sample, ("seed", "metadata.seed"), seed_field)
            if seed is None:
                raise PolicyError(
                    f"inspect sample #{idx} missing explicit seed (fail-closed; provide in sample/metadata or --seed-field)"
                )
            unit_val = _first_present(sample, ("unit_id", "metadata.unit_id", "id"), unit_id_field)
            if unit_val is None or str(unit_val) == "":
                raise PolicyError(f"inspect sample #{idx} missing unit_id/id")
            unit_id = str(unit_val)
            epoch = sample.get("epoch", 1)
            att_val = _first_present(sample, ("attempt_id", "uuid"), attempt_id_field)
            if att_val is not None and str(att_val) != "":
                attempt_id = f"{batch_id}:{att_val}" if batch_id else str(att_val)
            elif batch_id:
                attempt_id = f"{batch_id}:{unit_id}:e{epoch}"
            else:
                attempt_id = f"inspect:{unit_id}:e{epoch}"
            cluster_id = _first_present(sample, ("cluster_id", "metadata.cluster_id"))
            dispatched_at, elapsed_seconds = _extract_timing(sample)
            if sample.get("error"):
                err_text = str(sample["error"])
                origin = _classify_error_origin(err_text, sample.get("error_kind"))
                outcome, unobs, origin = _apply_observation_policy(origin, err_text, obs_policy, None)
            else:
                scores = sample.get("scores")
                if not isinstance(scores, dict) or target_scorer not in scores:
                    raise PolicyError(
                        f"inspect sample #{idx} ({unit_id}) missing pinned scorer {target_scorer!r} in scores "
                        f"(available: {sorted(scores.keys()) if isinstance(scores, dict) else []})"
                    )
                scorer_entry = scores[target_scorer]
                if isinstance(scorer_entry, dict) and scorer_entry.get("error"):
                    outcome, unobs, origin = _apply_observation_policy(
                        "scorer_error", str(scorer_entry["error"]), obs_policy, None
                    )
                else:
                    val = scorer_entry.get("value") if isinstance(scorer_entry, dict) else scorer_entry
                    if val in (1, 1.0, True, "C", "PASS", "pass"):
                        outcome = 0
                        unobs = None
                        origin = "model_evaluation"
                    elif val in (0, 0.0, False, "I", "FAIL", "fail"):
                        outcome = 1
                        unobs = None
                        origin = "model_evaluation"
                    else:
                        outcome, unobs, origin = _apply_observation_policy(
                            "scorer_error", f"inspect_unmappable_score:{val!r}", obs_policy, None
                        )
            outcome, unobs, origin = _apply_ingest_deadline(
                outcome=outcome,
                unobs=unobs,
                origin=origin,
                recorded_at=recorded_at,
                dispatched_at=dispatched_at,
                elapsed_seconds=elapsed_seconds,
                policy=policy,
            )
            records.append(
                {
                    "attempt_id": attempt_id,
                    "unit_id": unit_id,
                    "seed": seed,
                    "cluster_id": cluster_id,
                    "outcome": outcome,
                    "unobservable_reason": unobs,
                    "outcome_origin": origin,
                    "assigned_index": manifest_index.get(unit_id) if manifest_index is not None else None,
                    "dispatched_at": dispatched_at,
                    "elapsed_seconds": elapsed_seconds,
                    "lineage": default_lineage,
                    "protocol_attestation": default_attestation,
                    "recorded_at": recorded_at,
                    "source_adapter": "inspect",
                }
            )
        return records

    if adapter == "pytest":
        tests = doc.get("tests") if isinstance(doc, dict) else None
        if not isinstance(tests, list):
            raise PolicyError("pytest JSON report must contain tests list")
        for idx, t in enumerate(tests, start=1):
            if not isinstance(t, dict):
                raise PolicyError(f"pytest test #{idx} must be a JSON object")
            seed = _first_present(t, ("seed", "metadata.seed", "user_properties.seed"), seed_field)
            if seed is None:
                raise PolicyError(
                    f"pytest test #{idx} missing explicit seed (fail-closed; provide in test metadata/user_properties or --seed-field)"
                )
            unit_val = _first_present(t, ("unit_id", "metadata.unit_id", "nodeid"), unit_id_field)
            if unit_val is None or str(unit_val) == "":
                raise PolicyError(f"pytest test #{idx} missing unit_id/nodeid")
            unit_id = str(unit_val)
            att_val = _first_present(t, ("attempt_id", "metadata.attempt_id"), attempt_id_field)
            if att_val is not None and str(att_val) != "":
                attempt_id = f"{batch_id}:{att_val}" if batch_id else str(att_val)
            else:
                attempt_id = f"{batch_id}:{unit_id}" if batch_id else unit_id
            cluster_id = _first_present(t, ("cluster_id", "metadata.cluster_id"))
            dispatched_at, elapsed_seconds = _extract_timing(t)
            raw_out = t.get("outcome")
            longrepr = _first_present(t, ("error", "call.longrepr", "longrepr"))
            if raw_out == "passed":
                outcome = 0
                unobs = None
                origin = "model_evaluation"
            elif raw_out == "failed":
                explicit_kind = t.get("error_kind")
                if explicit_kind in ("timeout", "runner_error", "scorer_error"):
                    outcome, unobs, origin = _apply_observation_policy(
                        explicit_kind, str(longrepr or explicit_kind), obs_policy, 1
                    )
                else:
                    outcome = 1
                    unobs = None
                    origin = "model_evaluation"
            else:
                reason = str(longrepr) if longrepr else f"pytest_non_binary_outcome:{raw_out}"
                origin = _classify_error_origin(f"{raw_out} {reason}", t.get("error_kind"))
                outcome, unobs, origin = _apply_observation_policy(origin, reason, obs_policy, None)
            outcome, unobs, origin = _apply_ingest_deadline(
                outcome=outcome,
                unobs=unobs,
                origin=origin,
                recorded_at=recorded_at,
                dispatched_at=dispatched_at,
                elapsed_seconds=elapsed_seconds,
                policy=policy,
            )
            records.append(
                {
                    "attempt_id": attempt_id,
                    "unit_id": unit_id,
                    "seed": seed,
                    "cluster_id": cluster_id,
                    "outcome": outcome,
                    "unobservable_reason": unobs,
                    "outcome_origin": origin,
                    "assigned_index": manifest_index.get(unit_id) if manifest_index is not None else None,
                    "dispatched_at": dispatched_at,
                    "elapsed_seconds": elapsed_seconds,
                    "lineage": default_lineage,
                    "protocol_attestation": default_attestation,
                    "recorded_at": recorded_at,
                    "source_adapter": "pytest",
                }
            )
        return records

    raise PolicyError(f"unsupported ingest adapter: {adapter!r}")


def _build_chained_trial_lines(
    records: list[dict[str, Any]],
    *,
    policy: dict[str, Any],
    digest: str,
    start_seq: int,
    start_prev_hash: str,
) -> tuple[list[str], int, str]:
    seq = start_seq
    prev_hash = start_prev_hash
    new_lines: list[str] = []
    for rec in records:
        seq += 1
        entry: dict[str, Any] = {
            "schema_version": RUN_SCHEMA_VERSION,
            "entry_type": "trial",
            "family_id": policy["family_id"],
            "policy_digest": digest,
            "sequence": seq,
            "recorded_at": rec["recorded_at"],
            "prev_hash": prev_hash,
            "attempt_id": rec["attempt_id"],
            "unit_id": rec["unit_id"],
            "seed": rec["seed"],
            "cluster_id": rec["cluster_id"],
            "outcome": rec["outcome"],
            "unobservable_reason": rec["unobservable_reason"],
            "invalidation_reason": None,
            "source_adapter": rec["source_adapter"],
            "lineage": rec["lineage"],
            "protocol_attestation": rec["protocol_attestation"],
        }
        for opt_key in ("outcome_origin", "assigned_index", "dispatched_at", "elapsed_seconds"):
            if rec.get(opt_key) is not None:
                entry[opt_key] = rec[opt_key]
        entry_hash = compute_entry_hash(entry)
        entry["entry_hash"] = entry_hash
        prev_hash = entry_hash
        new_lines.append(canonical_json_bytes(entry).decode("utf-8"))
    return new_lines, seq, prev_hash
