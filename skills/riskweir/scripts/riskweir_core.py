"""Riskweir deterministic command implementations (Slice 1 — 28 ALPHA core).

Standalone Python 3.11+ stdlib tool for anytime-valid sequential statistical evaluation
over append-only hash-chained ledgers. Zero `.drift/` dependencies.

Exit codes:
  0: soglia_superata (valid crossing reached; epistemic only, owner_decision: null)
     or validate-policy / checkpoint / ingest / record-event succeeded
  1: prosegui (admissible evidence, threshold not yet crossed; check can_continue)
  2: incomparabile (integrity, checkpoint, lineage, sampling, or assumption violation)
  3: CLI usage, IO, or malformed policy/config error
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Iterator

from eprocess import (
    BernoulliLikelihoodRatioEProcess,
    DuplicateKeyError,
    EProcessSpec,
    GENESIS_PREV_HASH,
    RULE_ID,
    RiskweirMathError,
    canonical_digest,
    canonical_json_bytes,
    compute_entry_hash,
    loads_strict_json,
    p_star_budget_explanation,
)
from riskweir import EXIT_INCOMPARABILE, EXIT_PROSEGUI, EXIT_SOGLIA_SUPERATA, EXIT_TOOL_ERROR
from riskweir_editions import doctor_report

POLICY_SCHEMA_VERSION = "riskweir.policy/1"
RUN_SCHEMA_VERSION = "riskweir.run/1"
VERDICT_SCHEMA_VERSION = "riskweir.verdict/1"
CHECKPOINT_SCHEMA_VERSION = "riskweir.checkpoint/1"

_FAMILY_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_IMMUTABLE_DIGEST_RE = re.compile(r"^(sha256:[0-9a-f]{64}|git:[0-9a-f]{40})$")
_UTC_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$")
_DIGEST_PIN_FIELDS = ("model_digest", "prompt_digest", "dataset_digest", "scorer_digest")
_ALLOWED_ADAPTERS = frozenset({"neutral", "promptfoo", "inspect", "pytest"})
_ALLOWED_OUTCOME_ORIGINS = frozenset({"model_evaluation", "timeout", "runner_error", "scorer_error"})
_ALLOWED_CLAIM_SCOPES = frozenset({"all_attempted_units", "evaluable_responses_only"})
_ALLOWED_ERROR_ACTIONS = frozenset({"failure", "unobservable"})
_ALLOWED_EVAL_ORDERS = frozenset({"arrival", "assigned_prefix", "assigned_blocks"})

_POLICY_REQUIRED_KEYS = {
    "schema_version",
    "family_id",
    "family_registry_ref",
    "null_threshold",
    "alpha",
    "e_process_rule",
    "lineage_pin",
    "assumptions",
    "stop_rules",
}
_POLICY_ALLOWED_KEYS = _POLICY_REQUIRED_KEYS | {"description", "observation_policy"}

_LINEAGE_PIN_FIELDS = (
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
_LINEAGE_PIN_ALL_KEYS = set(_LINEAGE_PIN_FIELDS) | {"failure_criterion", "sampling_plan"}

_TRIAL_REQUIRED_KEYS = {
    "schema_version",
    "entry_type",
    "family_id",
    "policy_digest",
    "sequence",
    "recorded_at",
    "prev_hash",
    "entry_hash",
    "attempt_id",
    "unit_id",
    "seed",
    "cluster_id",
    "outcome",
    "unobservable_reason",
    "lineage",
    "protocol_attestation",
    "invalidation_reason",
}
_TRIAL_ALLOWED_KEYS = _TRIAL_REQUIRED_KEYS | {
    "source_adapter",
    "outcome_origin",
    "assigned_index",
    "dispatched_at",
    "elapsed_seconds",
}

_INVALIDATION_KEYS = {
    "schema_version",
    "entry_type",
    "family_id",
    "policy_digest",
    "sequence",
    "recorded_at",
    "prev_hash",
    "entry_hash",
    "target_sequence",
    "target_attempt_id",
    "invalidation_reason",
}

_STOP_KEYS = {
    "schema_version",
    "entry_type",
    "family_id",
    "policy_digest",
    "sequence",
    "recorded_at",
    "prev_hash",
    "entry_hash",
    "stop_kind",
    "stop_reason",
}


class PolicyError(ValueError):
    """Raised when eval-policy.json fails schema or precondition validation."""


class LedgerIntegrityError(ValueError):
    """Raised when an existing ledger fails chain or format checks during mutation."""


def _is_nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and len(val) > 0


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _is_valid_utc_timestamp(val: Any) -> bool:
    if not _is_nonempty_str(val) or not _UTC_TS_RE.match(val):
        return False
    try:
        datetime.fromisoformat(val[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def _parse_utc_timestamp(val: str) -> datetime:
    return datetime.fromisoformat(val[:-1] + "+00:00")


def _effective_evaluation_order(sampling_plan: dict[str, Any]) -> str:
    if "evaluation_order" in sampling_plan:
        return str(sampling_plan["evaluation_order"])
    if "assignment_manifest" in sampling_plan:
        return "assigned_prefix"
    return "arrival"


def _effective_deadline_action(policy: dict[str, Any]) -> str:
    sp = policy["lineage_pin"]["sampling_plan"]
    if "on_deadline_expired" in sp:
        return str(sp["on_deadline_expired"])
    obs_policy = policy.get("observation_policy")
    if isinstance(obs_policy, dict) and "on_timeout" in obs_policy:
        return str(obs_policy["on_timeout"])
    return "failure"


def _classify_error_origin(reason: str | None, explicit_kind: Any = None) -> str:
    if isinstance(explicit_kind, str) and explicit_kind in _ALLOWED_OUTCOME_ORIGINS:
        return explicit_kind
    low = (reason or "").lower()
    if "timeout" in low or "timed out" in low or "deadline" in low:
        return "timeout"
    if (
        "scorer" in low
        or "grader" in low
        or "unmappable_score" in low
        or "missing_boolean_success" in low
    ):
        return "scorer_error"
    return "runner_error"


def _apply_observation_policy(
    origin: str,
    reason: str | None,
    obs_policy: dict[str, Any] | None,
    legacy_outcome: int | None,
) -> tuple[int | None, str | None, str]:
    if obs_policy is None or origin == "model_evaluation":
        return legacy_outcome, (reason if legacy_outcome is None else None), origin
    mapping_key = {
        "timeout": "on_timeout",
        "runner_error": "on_runner_error",
        "scorer_error": "on_scorer_error",
    }[origin]
    if obs_policy[mapping_key] == "failure":
        return 1, None, origin
    return None, (reason or origin), origin


def _check_exact_keys(
    obj: Any,
    *,
    required: set[str],
    allowed: set[str],
    label: str,
) -> None:
    if not isinstance(obj, dict):
        raise PolicyError(f"{label} must be a JSON object")
    keys = set(obj.keys())
    missing = sorted(required - keys)
    extra = sorted(keys - allowed)
    if missing:
        raise PolicyError(f"{label} missing required keys: {', '.join(missing)}")
    if extra:
        raise PolicyError(f"{label} contains unknown keys: {', '.join(extra)}")


def validate_policy_dict(policy: Any) -> tuple[dict[str, Any], str, EProcessSpec]:
    """Strictly validate an eval-policy object and return (policy, policy_digest, EProcessSpec)."""
    _check_exact_keys(
        policy,
        required=_POLICY_REQUIRED_KEYS,
        allowed=_POLICY_ALLOWED_KEYS,
        label="eval-policy",
    )
    if policy["schema_version"] != POLICY_SCHEMA_VERSION:
        raise PolicyError(
            f"unsupported policy schema_version: {policy['schema_version']!r} "
            f"(expected {POLICY_SCHEMA_VERSION!r})"
        )
    if not _is_nonempty_str(policy["family_id"]) or not _FAMILY_ID_RE.match(policy["family_id"]):
        raise PolicyError(f"invalid family_id: {policy['family_id']!r}")
    if not _is_nonempty_str(policy["family_registry_ref"]):
        raise PolicyError("family_registry_ref must be a non-empty string")
    if "description" in policy and not isinstance(policy["description"], str):
        raise PolicyError("description must be a string")

    rule = policy["e_process_rule"]
    _check_exact_keys(
        rule,
        required={"rule_id", "alternative_q"},
        allowed={"rule_id", "alternative_q"},
        label="e_process_rule",
    )
    try:
        spec = EProcessSpec(
            null_threshold=policy["null_threshold"],
            alternative_q=rule["alternative_q"],
            alpha=policy["alpha"],
            rule_id=rule["rule_id"],
        )
    except RiskweirMathError as exc:
        raise PolicyError(str(exc)) from exc

    lp = policy["lineage_pin"]
    _check_exact_keys(
        lp,
        required=_LINEAGE_PIN_ALL_KEYS,
        allowed=_LINEAGE_PIN_ALL_KEYS,
        label="lineage_pin",
    )
    for field in _LINEAGE_PIN_FIELDS:
        if field == "generation_config":
            if not isinstance(lp[field], dict):
                raise PolicyError("lineage_pin.generation_config must be a JSON object")
        elif not _is_nonempty_str(lp[field]):
            raise PolicyError(f"lineage_pin.{field} must be a non-empty string")
        elif field in _DIGEST_PIN_FIELDS and not _IMMUTABLE_DIGEST_RE.match(lp[field]):
            raise PolicyError(
                f"lineage_pin.{field} must be an immutable digest (sha256:<64 hex> or git:<40 hex>), got {lp[field]!r}"
            )
    if not _is_nonempty_str(lp["failure_criterion"]):
        raise PolicyError("lineage_pin.failure_criterion must be a non-empty string")

    sp = lp["sampling_plan"]
    _check_exact_keys(
        sp,
        required={"plan_id", "seed_policy", "require_unique_unit_id", "require_unique_cluster_id"},
        allowed={
            "plan_id",
            "seed_policy",
            "expected_seeds",
            "require_unique_unit_id",
            "require_unique_cluster_id",
            "assignment_manifest",
            "evaluation_order",
            "block_size",
            "attempt_deadline_seconds",
            "manifest_deadline_at",
            "on_deadline_expired",
        },
        label="lineage_pin.sampling_plan",
    )
    if not _is_nonempty_str(sp["plan_id"]):
        raise PolicyError("sampling_plan.plan_id must be a non-empty string")
    if sp["seed_policy"] not in {"unique_per_trial", "deterministic_schedule", "recorded_only"}:
        raise PolicyError(f"invalid sampling_plan.seed_policy: {sp['seed_policy']!r}")
    if sp["seed_policy"] == "deterministic_schedule":
        seeds = sp.get("expected_seeds")
        if not isinstance(seeds, list) or len(seeds) == 0:
            raise PolicyError("sampling_plan.expected_seeds must be a non-empty list for deterministic_schedule")
        for s in seeds:
            if not (_is_strict_int(s) or _is_nonempty_str(s)):
                raise PolicyError(f"invalid expected_seeds element: {s!r}")
    elif "expected_seeds" in sp:
        seeds = sp["expected_seeds"]
        if not isinstance(seeds, list):
            raise PolicyError("sampling_plan.expected_seeds must be a list when provided (omit instead of null)")
        for s in seeds:
            if not (_is_strict_int(s) or _is_nonempty_str(s)):
                raise PolicyError(f"invalid expected_seeds element: {s!r}")
    if sp["require_unique_unit_id"] is not True:
        raise PolicyError("sampling_plan.require_unique_unit_id must be true in bernoulli_iid_v1")
    if not isinstance(sp["require_unique_cluster_id"], bool):
        raise PolicyError("sampling_plan.require_unique_cluster_id must be a boolean")

    manifest = sp.get("assignment_manifest")
    if "assignment_manifest" in sp:
        if not isinstance(manifest, list) or len(manifest) == 0 or not all(_is_nonempty_str(u) for u in manifest):
            raise PolicyError("sampling_plan.assignment_manifest must be a non-empty list of non-empty strings")
        if len(set(manifest)) != len(manifest):
            raise PolicyError("sampling_plan.assignment_manifest must not contain duplicate unit_id values")
    if "evaluation_order" in sp and sp["evaluation_order"] not in _ALLOWED_EVAL_ORDERS:
        raise PolicyError(f"invalid sampling_plan.evaluation_order: {sp['evaluation_order']!r}")
    eff_order = _effective_evaluation_order(sp)
    if eff_order in {"assigned_prefix", "assigned_blocks"} and not manifest:
        raise PolicyError(
            f"sampling_plan.assignment_manifest is required when evaluation_order is {eff_order!r}"
        )
    if eff_order == "assigned_blocks":
        bsize = sp.get("block_size")
        if not _is_strict_int(bsize) or bsize < 1:
            raise PolicyError("sampling_plan.block_size must be integer >= 1 for assigned_blocks")
        if manifest and bsize > len(manifest):
            raise PolicyError("sampling_plan.block_size must not exceed assignment_manifest length")
    elif "block_size" in sp:
        raise PolicyError("sampling_plan.block_size is only allowed when evaluation_order is 'assigned_blocks'")
    if "attempt_deadline_seconds" in sp and sp["attempt_deadline_seconds"] is not None:
        if not _is_strict_number(sp["attempt_deadline_seconds"]) or float(sp["attempt_deadline_seconds"]) <= 0.0:
            raise PolicyError("sampling_plan.attempt_deadline_seconds must be a finite positive number or null")
    if "manifest_deadline_at" in sp and sp["manifest_deadline_at"] is not None:
        if not _is_valid_utc_timestamp(sp["manifest_deadline_at"]):
            raise PolicyError("sampling_plan.manifest_deadline_at must be a valid UTC RFC3339 Z timestamp or null")
    if "on_deadline_expired" in sp and sp["on_deadline_expired"] not in _ALLOWED_ERROR_ACTIONS:
        raise PolicyError(
            f"sampling_plan.on_deadline_expired must be one of {sorted(_ALLOWED_ERROR_ACTIONS)}"
        )

    if "observation_policy" in policy:
        op = policy["observation_policy"]
        _check_exact_keys(
            op,
            required={"claim_scope", "on_timeout", "on_runner_error", "on_scorer_error"},
            allowed={
                "claim_scope",
                "on_timeout",
                "on_runner_error",
                "on_scorer_error",
                "model_failure_is_outcome_failure",
            },
            label="observation_policy",
        )
        if op["claim_scope"] not in _ALLOWED_CLAIM_SCOPES:
            raise PolicyError(f"invalid observation_policy.claim_scope: {op['claim_scope']!r}")
        for key in ("on_timeout", "on_runner_error", "on_scorer_error"):
            if op[key] not in _ALLOWED_ERROR_ACTIONS:
                raise PolicyError(f"invalid observation_policy.{key}: {op[key]!r}")
        if "model_failure_is_outcome_failure" in op and op["model_failure_is_outcome_failure"] is not True:
            raise PolicyError("observation_policy.model_failure_is_outcome_failure must be true")

    assump = policy["assumptions"]
    _check_exact_keys(
        assump,
        required={
            "population",
            "sampling_unit",
            "protocol",
            "require_attested_protocol",
            "authorized_attestors",
            "admissibility_criteria",
        },
        allowed={
            "population",
            "sampling_unit",
            "protocol",
            "require_attested_protocol",
            "authorized_attestors",
            "admissibility_criteria",
        },
        label="assumptions",
    )
    if not _is_nonempty_str(assump["population"]):
        raise PolicyError("assumptions.population must be a non-empty string")
    if not _is_nonempty_str(assump["sampling_unit"]):
        raise PolicyError("assumptions.sampling_unit must be a non-empty string")
    if assump["protocol"] != "bernoulli_iid_v1":
        raise PolicyError(f"unsupported assumptions.protocol: {assump['protocol']!r}")
    if not isinstance(assump["require_attested_protocol"], bool):
        raise PolicyError("assumptions.require_attested_protocol must be a boolean")
    attestors = assump["authorized_attestors"]
    if not isinstance(attestors, list) or not all(_is_nonempty_str(a) for a in attestors):
        raise PolicyError("assumptions.authorized_attestors must be a list of non-empty strings")
    if len(set(attestors)) != len(attestors):
        raise PolicyError("assumptions.authorized_attestors must not contain duplicates")
    if assump["require_attested_protocol"] and len(attestors) == 0:
        raise PolicyError(
            "assumptions.authorized_attestors must be non-empty when require_attested_protocol is true"
        )
    criteria = assump["admissibility_criteria"]
    if not isinstance(criteria, list) or len(criteria) == 0 or not all(_is_nonempty_str(c) for c in criteria):
        raise PolicyError("assumptions.admissibility_criteria must be a non-empty list of strings")

    sr = policy["stop_rules"]
    _check_exact_keys(
        sr,
        required={
            "crossing_threshold_formula",
            "max_trials",
            "futility_min_log_e",
            "max_unobservable_count",
            "max_unobservable_rate",
            "on_unobservable_exceeded",
            "on_invalidation",
            "allow_entries_after_crossing",
        },
        allowed={
            "crossing_threshold_formula",
            "max_trials",
            "futility_min_log_e",
            "max_unobservable_count",
            "max_unobservable_rate",
            "on_unobservable_exceeded",
            "on_invalidation",
            "allow_entries_after_crossing",
        },
        label="stop_rules",
    )
    if sr["crossing_threshold_formula"] != "1/alpha":
        raise PolicyError("stop_rules.crossing_threshold_formula must be '1/alpha'")
    if sr["max_trials"] is not None and (not _is_strict_int(sr["max_trials"]) or sr["max_trials"] < 1):
        raise PolicyError("stop_rules.max_trials must be integer >= 1 or null")
    if sr["futility_min_log_e"] is not None:
        if not _is_strict_number(sr["futility_min_log_e"]) or float(sr["futility_min_log_e"]) >= 0.0:
            raise PolicyError("stop_rules.futility_min_log_e must be a finite negative number or null")
    if not _is_strict_int(sr["max_unobservable_count"]) or sr["max_unobservable_count"] < 0:
        raise PolicyError("stop_rules.max_unobservable_count must be integer >= 0")
    if not _is_strict_number(sr["max_unobservable_rate"]) or not (0.0 <= float(sr["max_unobservable_rate"]) <= 1.0):
        raise PolicyError("stop_rules.max_unobservable_rate must be a number in [0, 1]")
    if sr["on_unobservable_exceeded"] != "incomparabile":
        raise PolicyError("stop_rules.on_unobservable_exceeded must be 'incomparabile'")
    if sr["on_invalidation"] != "incomparabile":
        raise PolicyError("stop_rules.on_invalidation must be 'incomparabile'")
    if not isinstance(sr["allow_entries_after_crossing"], bool):
        raise PolicyError("stop_rules.allow_entries_after_crossing must be a boolean")

    digest = canonical_digest(policy)
    return policy, digest, spec


def load_policy(path: Path) -> tuple[dict[str, Any], str, EProcessSpec]:
    """Load and validate an eval-policy.json file from disk."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read policy file {path}: {exc}") from exc
    try:
        parsed = loads_strict_json(raw)
    except (json.JSONDecodeError, DuplicateKeyError, ValueError) as exc:
        raise PolicyError(f"invalid policy JSON in {path}: {exc}") from exc
    return validate_policy_dict(parsed)


def load_checkpoint(path: Path) -> dict[str, Any]:
    """Load and structurally validate an anchored checkpoint JSON file."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read checkpoint file {path}: {exc}") from exc
    try:
        cp = loads_strict_json(raw)
    except (json.JSONDecodeError, DuplicateKeyError, ValueError) as exc:
        raise PolicyError(f"invalid checkpoint JSON in {path}: {exc}") from exc
    return validate_checkpoint_dict(cp)


def validate_checkpoint_dict(cp: Any) -> dict[str, Any]:
    """Validate an already loaded checkpoint without reopening its source."""
    required = {"schema_version", "family_id", "policy_digest", "sequence", "entry_hash"}
    _check_exact_keys(cp, required=required, allowed=required, label="checkpoint")
    if cp["schema_version"] != CHECKPOINT_SCHEMA_VERSION:
        raise PolicyError(f"unsupported checkpoint schema_version: {cp['schema_version']!r}")
    if not _is_nonempty_str(cp["family_id"]):
        raise PolicyError("checkpoint.family_id must be a non-empty string")
    if not _is_nonempty_str(cp["policy_digest"]) or not _SHA256_RE.match(cp["policy_digest"]):
        raise PolicyError("checkpoint.policy_digest must be a sha256 digest")
    if not _is_strict_int(cp["sequence"]) or cp["sequence"] < 0:
        raise PolicyError("checkpoint.sequence must be integer >= 0")
    if not _is_nonempty_str(cp["entry_hash"]) or not _SHA256_RE.match(cp["entry_hash"]):
        raise PolicyError("checkpoint.entry_hash must be a sha256 digest")
    return cp


def _diag(code: str, severity: str, sequence: int | None, message: str) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "sequence": sequence,
        "message": message,
    }


def _expected_trial_lineage(policy: dict[str, Any]) -> dict[str, Any]:
    lp = policy["lineage_pin"]
    return {field: lp[field] for field in _LINEAGE_PIN_FIELDS}


def _empty_origin_counts() -> dict[str, dict[str, int]]:
    return {
        "model_evaluation": {"successes": 0, "failures": 0},
        "timeout": {"failures": 0, "unobservable": 0},
        "runner_error": {"failures": 0, "unobservable": 0},
        "scorer_error": {"failures": 0, "unobservable": 0},
        "unspecified": {"successes": 0, "failures": 0, "unobservable": 0},
    }


def _record_origin_count(origin_counts: dict[str, dict[str, int]], entry: dict[str, Any]) -> None:
    origin = entry.get("outcome_origin")
    outcome = entry.get("outcome")
    if origin == "model_evaluation":
        if outcome == 0:
            origin_counts["model_evaluation"]["successes"] += 1
        elif outcome == 1:
            origin_counts["model_evaluation"]["failures"] += 1
        elif outcome is None:
            origin_counts["unspecified"]["unobservable"] += 1
    elif origin in ("timeout", "runner_error", "scorer_error"):
        if outcome == 1:
            origin_counts[origin]["failures"] += 1
        elif outcome is None:
            origin_counts[origin]["unobservable"] += 1
        elif outcome == 0:
            origin_counts["unspecified"]["successes"] += 1
    else:
        if outcome == 0:
            origin_counts["unspecified"]["successes"] += 1
        elif outcome == 1:
            origin_counts["unspecified"]["failures"] += 1
        elif outcome is None:
            origin_counts["unspecified"]["unobservable"] += 1


def evaluate_ledger(
    policy: dict[str, Any],
    policy_digest: str,
    spec: EProcessSpec,
    ledger_lines: list[str],
    *,
    checkpoint: dict[str, Any] | None = None,
    require_checkpoint: bool = False,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate a JSONL ledger against a validated policy and optional checkpoint."""
    diagnostics: list[dict[str, Any]] = []
    expected_lineage = _expected_trial_lineage(policy)
    sampling_plan = policy["lineage_pin"]["sampling_plan"]
    assumptions = policy["assumptions"]
    stop_rules = policy["stop_rules"]
    obs_policy = policy.get("observation_policy")
    authorized_attestors = set(assumptions["authorized_attestors"])

    eval_order = _effective_evaluation_order(sampling_plan)
    manifest: list[str] | None = sampling_plan.get("assignment_manifest")
    manifest_index: dict[str, int] | None = (
        {uid: i for i, uid in enumerate(manifest)} if manifest is not None else None
    )
    use_prefix_order = eval_order in ("assigned_prefix", "assigned_blocks")
    attempt_deadline_s = sampling_plan.get("attempt_deadline_seconds")
    manifest_deadline_at = sampling_plan.get("manifest_deadline_at")
    deadline_action = (
        _effective_deadline_action(policy)
        if (attempt_deadline_s is not None or manifest_deadline_at is not None)
        else None
    )
    if as_of is not None and not _is_valid_utc_timestamp(as_of):
        raise PolicyError(f"as_of must be a valid UTC RFC3339 Z timestamp: {as_of!r}")

    expected_prev_hash = GENESIS_PREV_HASH
    head_sequence = 0
    head_hash = GENESIS_PREV_HASH
    chain_valid = True

    total_entries = 0
    trial_entries = 0
    unobservable_trials = 0
    invalidation_entries = 0
    stop_entries = 0

    seen_attempts: dict[str, int] = {}
    attempt_by_seq: dict[int, str] = {}
    seen_units: dict[str, int] = {}
    seen_seeds: dict[str, int] = {}
    seen_clusters: dict[str, int] = {}
    hash_by_sequence: dict[int, str] = {0: GENESIS_PREV_HASH}
    arrived_by_idx: dict[int, tuple[int, dict[str, Any]]] = {}
    latest_recorded_at: str | None = None
    origin_counts = _empty_origin_counts()

    eproc = BernoulliLikelihoodRatioEProcess(spec)
    prudent_eproc = BernoulliLikelihoodRatioEProcess(spec)
    explicit_stop_reason: str | None = None
    explicit_stop_seq: int | None = None
    futility_stopped_seq: int | None = None
    crossed_before_current = False

    for line_no, raw_line in enumerate(ledger_lines, start=1):
        if raw_line.strip() == "":
            chain_valid = False
            diagnostics.append(
                _diag("blank_ledger_line", "error", line_no, f"blank line at line {line_no} is not allowed")
            )
            continue

        total_entries += 1
        try:
            entry = loads_strict_json(raw_line)
        except DuplicateKeyError as exc:
            chain_valid = False
            diagnostics.append(_diag("duplicate_json_key", "error", line_no, f"line {line_no}: {exc}"))
            continue
        except (json.JSONDecodeError, ValueError) as exc:
            chain_valid = False
            diagnostics.append(_diag("malformed_json", "error", line_no, f"line {line_no}: {exc}"))
            continue

        if not isinstance(entry, dict):
            chain_valid = False
            diagnostics.append(_diag("invalid_entry_type", "error", line_no, f"line {line_no} is not a JSON object"))
            continue

        seq = entry.get("sequence")
        seq_ref = seq if _is_strict_int(seq) else line_no

        if entry.get("schema_version") != RUN_SCHEMA_VERSION:
            chain_valid = False
            diagnostics.append(
                _diag(
                    "invalid_schema_version",
                    "error",
                    seq_ref,
                    f"unexpected schema_version {entry.get('schema_version')!r}",
                )
            )
            continue

        if entry.get("family_id") != policy["family_id"]:
            diagnostics.append(
                _diag(
                    "family_id_mismatch",
                    "error",
                    seq_ref,
                    f"entry family_id {entry.get('family_id')!r} != policy family_id {policy['family_id']!r}",
                )
            )

        if entry.get("policy_digest") != policy_digest:
            diagnostics.append(
                _diag(
                    "policy_digest_mismatch",
                    "error",
                    seq_ref,
                    f"entry policy_digest {entry.get('policy_digest')!r} != policy digest {policy_digest!r}",
                )
            )

        if not _is_strict_int(seq) or seq != line_no:
            chain_valid = False
            diagnostics.append(
                _diag("sequence_order_violation", "error", seq_ref, f"expected sequence {line_no}, got {seq!r}")
            )

        recorded_at = entry.get("recorded_at")
        if not _is_valid_utc_timestamp(recorded_at):
            diagnostics.append(
                _diag("invalid_timestamp", "error", seq_ref, f"recorded_at must be a valid UTC RFC3339 Z timestamp: {recorded_at!r}")
            )
        elif latest_recorded_at is None or _parse_utc_timestamp(recorded_at) > _parse_utc_timestamp(latest_recorded_at):
            latest_recorded_at = recorded_at

        prev_hash = entry.get("prev_hash")
        entry_hash = entry.get("entry_hash")
        if not _is_nonempty_str(prev_hash) or not _SHA256_RE.match(prev_hash):
            chain_valid = False
            diagnostics.append(_diag("invalid_prev_hash", "error", seq_ref, f"malformed prev_hash: {prev_hash!r}"))
        elif prev_hash != expected_prev_hash:
            chain_valid = False
            diagnostics.append(
                _diag(
                    "hash_chain_broken",
                    "error",
                    seq_ref,
                    f"prev_hash {prev_hash} != expected {expected_prev_hash}",
                )
            )

        if not _is_nonempty_str(entry_hash) or not _SHA256_RE.match(entry_hash):
            chain_valid = False
            diagnostics.append(_diag("invalid_entry_hash", "error", seq_ref, f"malformed entry_hash: {entry_hash!r}"))
        else:
            recomputed = compute_entry_hash(entry)
            if recomputed != entry_hash:
                chain_valid = False
                diagnostics.append(
                    _diag(
                        "entry_hash_tampered",
                        "error",
                        seq_ref,
                        f"stored entry_hash {entry_hash} != recomputed {recomputed}",
                    )
                )
            expected_prev_hash = entry_hash
            head_hash = entry_hash
            if _is_strict_int(seq):
                head_sequence = seq
                hash_by_sequence[seq] = entry_hash

        entry_type = entry.get("entry_type")
        if explicit_stop_seq is not None and entry_type != "invalidation":
            diagnostics.append(
                _diag(
                    "entries_after_stop",
                    "error",
                    seq_ref,
                    f"entry at sequence {seq_ref} appears after non-positive stop at sequence {explicit_stop_seq}",
                )
            )

        if entry_type == "trial":
            trial_entries += 1
            if not use_prefix_order and futility_stopped_seq is not None:
                diagnostics.append(
                    _diag(
                        "entries_after_futility_stop",
                        "error",
                        seq_ref,
                        f"trial at sequence {seq_ref} recorded after irreversible futility stop at sequence {futility_stopped_seq}",
                    )
                )
            prev_admissible = eproc.trials
            assigned_idx = _validate_trial_entry(
                entry=entry,
                seq_ref=seq_ref,
                trial_index=trial_entries - 1,
                expected_lineage=expected_lineage,
                sampling_plan=sampling_plan,
                assumptions=assumptions,
                authorized_attestors=authorized_attestors,
                stop_rules=stop_rules,
                obs_policy=obs_policy,
                manifest_index=manifest_index,
                use_prefix_order=use_prefix_order,
                attempt_deadline_s=attempt_deadline_s,
                manifest_deadline_at=manifest_deadline_at,
                deadline_action=deadline_action,
                seen_attempts=seen_attempts,
                attempt_by_seq=attempt_by_seq,
                seen_units=seen_units,
                seen_seeds=seen_seeds,
                seen_clusters=seen_clusters,
                eproc=None if use_prefix_order else eproc,
                prudent_eproc=None if use_prefix_order else prudent_eproc,
                crossed_before_current=crossed_before_current,
                diagnostics=diagnostics,
            )
            if entry.get("outcome") is None:
                unobservable_trials += 1
            if assigned_idx is not None and assigned_idx not in arrived_by_idx:
                arrived_by_idx[assigned_idx] = (seq_ref, entry)
            if not use_prefix_order:
                _record_origin_count(origin_counts, entry)
                if eproc.first_crossing_step is not None:
                    crossed_before_current = True
                fut_bound = stop_rules["futility_min_log_e"]
                if (
                    futility_stopped_seq is None
                    and fut_bound is not None
                    and eproc.trials > prev_admissible
                    and eproc.first_crossing_step is None
                    and eproc.log_e <= float(fut_bound)
                ):
                    futility_stopped_seq = seq_ref
                max_trials = stop_rules["max_trials"]
                if max_trials is not None and eproc.trials > max_trials:
                    diagnostics.append(
                        _diag(
                            "entries_after_max_trials",
                            "error",
                            seq_ref,
                            f"admissible trial count {eproc.trials} exceeds pre-registered max_trials {max_trials}",
                        )
                    )

        elif entry_type == "invalidation":
            invalidation_entries += 1
            keys = set(entry.keys())
            if keys != _INVALIDATION_KEYS:
                diagnostics.append(
                    _diag(
                        "invalid_invalidation_schema",
                        "error",
                        seq_ref,
                        f"invalidation keys mismatch: missing={sorted(_INVALIDATION_KEYS - keys)} "
                        f"extra={sorted(keys - _INVALIDATION_KEYS)}",
                    )
                )
            t_seq = entry.get("target_sequence")
            t_att = entry.get("target_attempt_id")
            reason = entry.get("invalidation_reason")
            if not _is_strict_int(t_seq) or t_seq < 1 or t_seq >= line_no:
                diagnostics.append(
                    _diag(
                        "invalid_invalidation_target",
                        "error",
                        seq_ref,
                        f"target_sequence {t_seq!r} must reference an earlier entry",
                    )
                )
            elif attempt_by_seq.get(t_seq) != t_att:
                diagnostics.append(
                    _diag(
                        "invalidation_attempt_mismatch",
                        "error",
                        seq_ref,
                        f"target_attempt_id {t_att!r} does not match sequence {t_seq}",
                    )
                )
            if not _is_nonempty_str(reason):
                diagnostics.append(
                    _diag("missing_invalidation_reason", "error", seq_ref, "invalidation_reason must be non-empty")
                )
            # Fail closed: retroactive invalidation never silently deletes outcomes to improve E_t.
            diagnostics.append(
                _diag(
                    "retroactive_invalidation",
                    "error",
                    seq_ref,
                    f"family invalidated by entry {seq_ref} targeting sequence {t_seq} ({t_att}): {reason}",
                )
            )

        elif entry_type == "stop":
            stop_entries += 1
            keys = set(entry.keys())
            if keys != _STOP_KEYS:
                diagnostics.append(
                    _diag(
                        "invalid_stop_schema",
                        "error",
                        seq_ref,
                        f"stop keys mismatch: missing={sorted(_STOP_KEYS - keys)} "
                        f"extra={sorted(keys - _STOP_KEYS)}",
                    )
                )
            stop_kind = entry.get("stop_kind")
            stop_reason = entry.get("stop_reason")
            if stop_kind not in {"administrative_stop", "futility_stop"}:
                diagnostics.append(
                    _diag("invalid_stop_kind", "error", seq_ref, f"unsupported stop_kind: {stop_kind!r}")
                )
            if not _is_nonempty_str(stop_reason):
                diagnostics.append(
                    _diag("missing_stop_reason", "error", seq_ref, "stop_reason must be non-empty")
                )
            if crossed_before_current:
                diagnostics.append(
                    _diag(
                        "stop_after_crossing",
                        "error",
                        seq_ref,
                        f"non-positive stop at sequence {seq_ref} cannot follow threshold crossing",
                    )
                )
            if explicit_stop_seq is None:
                explicit_stop_seq = seq_ref
                explicit_stop_reason = str(stop_kind)
            else:
                diagnostics.append(
                    _diag(
                        "duplicate_stop_entry",
                        "error",
                        seq_ref,
                        f"duplicate stop entry at sequence {seq_ref} (already stopped at sequence {explicit_stop_seq})",
                    )
                )

        else:
            diagnostics.append(
                _diag("unknown_entry_type", "error", seq_ref, f"unsupported entry_type: {entry_type!r}")
            )

    # Prefix / fixed-block evaluation when assignment_manifest governs evaluation order
    assignment_payload: dict[str, Any] | None = None
    evaluated_unobservable_trials = unobservable_trials
    evaluated_trial_entries = trial_entries
    if manifest is not None:
        gap_idx = 0
        while gap_idx < len(manifest) and gap_idx in arrived_by_idx:
            gap_idx += 1
        complete_blocks: int | None = None
        if eval_order == "assigned_prefix":
            evaluated_count = gap_idx
        elif eval_order == "assigned_blocks":
            bsize = int(sampling_plan["block_size"])
            if gap_idx == len(manifest):
                evaluated_count = len(manifest)
                complete_blocks = math.ceil(len(manifest) / bsize)
            else:
                complete_blocks = gap_idx // bsize
                evaluated_count = complete_blocks * bsize
        else:
            evaluated_count = len(arrived_by_idx)

        queued_indices = sorted(i for i in arrived_by_idx if i >= evaluated_count) if use_prefix_order else []
        pending_indices = [i for i in range(len(manifest)) if i not in arrived_by_idx]
        blocking_gap_unit_id = manifest[gap_idx] if gap_idx < len(manifest) else None

        if use_prefix_order:
            evaluated_unobservable_trials = 0
            evaluated_trial_entries = evaluated_count
            fut_bound = stop_rules["futility_min_log_e"]
            max_trials_limit = stop_rules["max_trials"]
            for idx in range(evaluated_count):
                seq_i, ent_i = arrived_by_idx[idx]
                _record_origin_count(origin_counts, ent_i)
                if futility_stopped_seq is not None:
                    diagnostics.append(
                        _diag(
                            "entries_after_futility_stop",
                            "error",
                            seq_i,
                            f"evaluated assigned unit index {idx} (seq {seq_i}) follows irreversible futility stop at seq {futility_stopped_seq}",
                        )
                    )
                out_i = ent_i.get("outcome")
                prev_adm = eproc.trials
                if out_i is None:
                    evaluated_unobservable_trials += 1
                    prudent_eproc.update(1)
                elif not isinstance(out_i, bool) and out_i in (0, 1):
                    if crossed_before_current and not stop_rules["allow_entries_after_crossing"]:
                        diagnostics.append(
                            _diag(
                                "entries_after_crossing_disallowed",
                                "error",
                                seq_i,
                                "admissible trial in evaluated assigned prefix follows crossing with allow_entries_after_crossing=false",
                            )
                        )
                    eproc.update(out_i)
                    prudent_eproc.update(out_i)
                if eproc.first_crossing_step is not None:
                    crossed_before_current = True
                if (
                    futility_stopped_seq is None
                    and fut_bound is not None
                    and eproc.trials > prev_adm
                    and eproc.first_crossing_step is None
                    and eproc.log_e <= float(fut_bound)
                ):
                    futility_stopped_seq = seq_i
                if max_trials_limit is not None and eproc.trials > max_trials_limit:
                    diagnostics.append(
                        _diag(
                            "entries_after_max_trials",
                            "error",
                            seq_i,
                            f"admissible trial count {eproc.trials} exceeds pre-registered max_trials {max_trials_limit}",
                        )
                    )
            if explicit_stop_seq is not None and eproc.first_crossing_step is not None:
                diagnostics.append(
                    _diag(
                        "stop_after_crossing",
                        "error",
                        explicit_stop_seq,
                        f"non-positive stop at sequence {explicit_stop_seq} cannot follow threshold crossing",
                    )
                )
            if queued_indices:
                diagnostics.append(
                    _diag(
                        "out_of_order_prefix_blocked",
                        "info",
                        None,
                        f"{len(queued_indices)} arrived trial(s) queued out-of-order behind missing unit "
                        f"{blocking_gap_unit_id!r} (index {gap_idx}); evaluated prefix length={evaluated_count}.",
                    )
                )

        expired_missing_units: list[str] = []
        if manifest_deadline_at is not None and pending_indices:
            dl_dt = _parse_utc_timestamp(manifest_deadline_at)
            ref_ts = as_of or latest_recorded_at
            if ref_ts is not None and _parse_utc_timestamp(ref_ts) > dl_dt:
                expired_missing_units = [manifest[i] for i in pending_indices]
                diagnostics.append(
                    _diag(
                        "assigned_units_deadline_expired",
                        "warning",
                        None,
                        f"{len(expired_missing_units)} assigned unit(s) remain missing past manifest_deadline_at "
                        f"{manifest_deadline_at}: {', '.join(expired_missing_units[:5])}",
                    )
                )

        assignment_payload = {
            "evaluation_order": eval_order,
            "manifest_size": len(manifest),
            "arrived_units": len(arrived_by_idx),
            "evaluated_prefix_len": evaluated_count,
            "queued_out_of_order_trials": len(queued_indices),
            "pending_assigned_units": len(pending_indices),
            "blocking_gap_index": gap_idx if gap_idx < len(manifest) else None,
            "blocking_gap_unit_id": blocking_gap_unit_id,
            "block_size": sampling_plan.get("block_size"),
            "complete_blocks": complete_blocks,
            "attempt_deadline_seconds": attempt_deadline_s,
            "manifest_deadline_at": manifest_deadline_at,
            "on_deadline_expired": deadline_action,
            "expired_missing_units": expired_missing_units,
        }

    stats_obj = eproc.snapshot()
    max_trials_cfg = stop_rules["max_trials"]
    is_terminal = (
        stats_obj.crossed
        or explicit_stop_seq is not None
        or futility_stopped_seq is not None
        or (max_trials_cfg is not None and stats_obj.trials >= max_trials_cfg)
    )

    # Unobservable / missing bounds check:
    # - max_unobservable_count is irreversible and enforced at every step.
    # - max_unobservable_rate is enforced as an error at crossing/closure or whenever
    #   provably unrecoverable within max_trials; while open and recoverable, emit a warning
    #   so early batches do not permanently deadlock the family on a single timeout.
    if unobservable_trials > stop_rules["max_unobservable_count"]:
        diagnostics.append(
            _diag(
                "unobservable_count_exceeded",
                "error",
                None,
                f"unobservable trials ({unobservable_trials}) exceed max_unobservable_count "
                f"({stop_rules['max_unobservable_count']})",
            )
        )
    if evaluated_trial_entries > 0:
        unobs_rate = evaluated_unobservable_trials / evaluated_trial_entries
        max_rate = float(stop_rules["max_unobservable_rate"])
        if unobs_rate > max_rate:
            provably_unrecoverable = (
                max_trials_cfg is not None
                and (evaluated_unobservable_trials / (max_trials_cfg + evaluated_unobservable_trials)) > max_rate
            )
            if is_terminal or provably_unrecoverable:
                diagnostics.append(
                    _diag(
                        "unobservable_rate_exceeded",
                        "error",
                        None,
                        f"unobservable rate ({unobs_rate:.4f}) exceeds max_unobservable_rate ({max_rate})",
                    )
                )
            else:
                diagnostics.append(
                    _diag(
                        "unobservable_rate_above_bound_recoverable",
                        "warning",
                        None,
                        f"current unobservable rate ({unobs_rate:.4f}) exceeds max_unobservable_rate ({max_rate}) "
                        "while family is open; must fall within bound before crossing or closure",
                    )
                )

    # Checkpoint continuity verification (detects truncation / rewrite / parallel ledger fork)
    cp_info: dict[str, Any] = {
        "provided": checkpoint is not None,
        "verified": None,
        "anchored_sequence": None,
        "anchored_hash": None,
        "head_anchored": False,
        "unanchored_tail_len": head_sequence,
    }
    if checkpoint is not None:
        cp_seq = checkpoint["sequence"]
        cp_hash = checkpoint["entry_hash"]
        cp_info["anchored_sequence"] = cp_seq
        cp_info["anchored_hash"] = cp_hash
        cp_ok = True
        if checkpoint["family_id"] != policy["family_id"]:
            cp_ok = False
            diagnostics.append(
                _diag(
                    "checkpoint_family_mismatch",
                    "error",
                    cp_seq,
                    f"checkpoint family_id {checkpoint['family_id']!r} != policy {policy['family_id']!r}",
                )
            )
        if checkpoint["policy_digest"] != policy_digest:
            cp_ok = False
            diagnostics.append(
                _diag(
                    "checkpoint_policy_mismatch",
                    "error",
                    cp_seq,
                    f"checkpoint policy_digest {checkpoint['policy_digest']!r} != policy {policy_digest!r}",
                )
            )
        if cp_seq > head_sequence:
            cp_ok = False
            diagnostics.append(
                _diag(
                    "checkpoint_truncated_ledger",
                    "error",
                    cp_seq,
                    f"ledger head_sequence ({head_sequence}) is behind anchored checkpoint sequence ({cp_seq})",
                )
            )
        elif hash_by_sequence.get(cp_seq) != cp_hash:
            cp_ok = False
            diagnostics.append(
                _diag(
                    "checkpoint_hash_mismatch",
                    "error",
                    cp_seq,
                    f"ledger hash at sequence {cp_seq} ({hash_by_sequence.get(cp_seq)}) "
                    f"!= anchored checkpoint hash ({cp_hash})",
                )
            )
        cp_info["verified"] = cp_ok
        if cp_ok:
            unanchored_tail = head_sequence - cp_seq
            cp_info["unanchored_tail_len"] = unanchored_tail
            cp_info["head_anchored"] = (cp_seq == head_sequence and cp_hash == head_hash)
            if unanchored_tail > 0:
                diagnostics.append(
                    _diag(
                        "checkpoint_head_unanchored",
                        "warning",
                        cp_seq,
                        f"Anchored checkpoint covers prefix up to sequence {cp_seq}; {unanchored_tail} trailing "
                        f"entry/entries ({cp_seq + 1}..{head_sequence}) are unanchored (prefix integrity != head freshness).",
                    )
                )
        else:
            cp_info["head_anchored"] = False
            cp_info["unanchored_tail_len"] = None

    if checkpoint is None:
        if require_checkpoint:
            diagnostics.append(
                _diag(
                    "checkpoint_required_missing",
                    "error",
                    None,
                    "--require-checkpoint is active and no external checkpoint was provided.",
                )
            )
        else:
            diagnostics.append(
                _diag(
                    "checkpoint_not_provided",
                    "warning",
                    None,
                    "No external checkpoint provided; verify ledger head against a protected anchor before acting.",
                )
            )

    has_errors = any(d["severity"] == "error" for d in diagnostics)

    limitations = [
        "Statistical evidence applies solely to the pinned population, sampling unit, lineage, and binary failure criterion.",
        "soglia_superata is epistemic evidence under H0: p_failure >= theta_0 and does not authorize release or deploy (owner_decision: null).",
        "Hash-chain integrity alone cannot detect an omitted parallel ledger unless anchored to an external trusted checkpoint.",
        "Binary outcomes alone cannot prove absence of latent unrecorded dependence between trials.",
    ]

    declared_claim_scope = (
        str(obs_policy["claim_scope"]) if isinstance(obs_policy, dict) else "evaluable_responses_only"
    )
    observation_payload = {
        "claim_scope": declared_claim_scope,
        "policy_explicit": isinstance(obs_policy, dict),
        "mappings": (
            {
                "on_timeout": obs_policy["on_timeout"],
                "on_runner_error": obs_policy["on_runner_error"],
                "on_scorer_error": obs_policy["on_scorer_error"],
                "model_failure_is_outcome_failure": True,
            }
            if isinstance(obs_policy, dict)
            else None
        ),
        "origin_counts": origin_counts,
    }

    if has_errors:
        verdict = "incomparabile"
        statistics_payload = None
        sensitivity_payload = None
        stopping = {
            "can_continue": False,
            "closed": True,
            "stop_reason": "incomparabile",
            "first_crossing_step": None,
        }
    elif stats_obj.crossed:
        verdict = "soglia_superata"
        statistics_payload = stats_obj.to_dict()
        stopping = {
            "can_continue": False,
            "closed": True,
            "stop_reason": "threshold_crossed",
            "first_crossing_step": stats_obj.first_crossing_step,
        }
        if stats_obj.post_crossing_trials > 0:
            diagnostics.append(
                _diag(
                    "post_crossing_trials_present",
                    "info",
                    stats_obj.first_crossing_step,
                    f"{stats_obj.post_crossing_trials} admissible trial(s) recorded after first crossing at step "
                    f"{stats_obj.first_crossing_step} (allowed by policy).",
                )
            )
    else:
        verdict = "prosegui"
        statistics_payload = stats_obj.to_dict()
        closed = False
        stop_reason: str | None = None
        if explicit_stop_reason is not None:
            closed = True
            stop_reason = explicit_stop_reason
        elif futility_stopped_seq is not None:
            closed = True
            stop_reason = "futility_bound_reached"
        elif stop_rules["max_trials"] is not None and stats_obj.trials >= stop_rules["max_trials"]:
            closed = True
            stop_reason = "max_trials_reached"
        stopping = {
            "can_continue": not closed,
            "closed": closed,
            "stop_reason": stop_reason,
            "first_crossing_step": None,
        }

    if not has_errors:
        prudent_stats = prudent_eproc.snapshot()
        prudent_verdict = "soglia_superata" if prudent_stats.crossed else "prosegui"
        verdict_changed = verdict != prudent_verdict
        claim_limited = verdict_changed
        effective_scope = (
            "evaluable_responses_only_sensitive_to_missingness"
            if claim_limited
            else declared_claim_scope
        )
        e_null_str = (
            f"{stats_obj.e_value:.4f}" if stats_obj.e_value is not None else f"exp({stats_obj.log_e:.4f})"
        )
        e_fail_str = (
            f"{prudent_stats.e_value:.4f}"
            if prudent_stats.e_value is not None
            else f"exp({prudent_stats.log_e:.4f})"
        )
        if evaluated_unobservable_trials == 0:
            explanation = "No unobservable trials in evaluated sequence; M_null and M_fail agree identically."
        elif verdict_changed:
            explanation = (
                f"Verdict changes under prudent recalculation counting {evaluated_unobservable_trials} "
                f"unobservable trial(s) as failures: M_null={verdict} (E={e_null_str}) vs "
                f"M_fail={prudent_verdict} (E={e_fail_str}); claim is limited to evaluable responses only."
            )
            diagnostics.append(
                _diag("missingness_sensitivity_verdict_flip", "warning", None, explanation)
            )
            if declared_claim_scope == "all_attempted_units":
                diagnostics.append(
                    _diag(
                        "claim_scope_limited_by_missingness",
                        "warning",
                        None,
                        "Policy declares claim_scope='all_attempted_units' but M_fail does not cross; "
                        "claim cannot extend to all attempted units.",
                    )
                )
            limitations.append(
                f"Missingness sensitivity: counting {evaluated_unobservable_trials} unobservable trial(s) as failures "
                f"changes M_null={verdict} to M_fail={prudent_verdict}; claim is restricted to evaluable responses only."
            )
        else:
            explanation = (
                f"Verdict unchanged ({verdict}) when counting {evaluated_unobservable_trials} unobservable "
                f"trial(s) as failures (M_null E={e_null_str} vs M_fail E={e_fail_str})."
            )
        sensitivity_payload = {
            "method": "prudent_null_as_failure",
            "unobservable_trials": evaluated_unobservable_trials,
            "primary_verdict_m_null": verdict,
            "prudent_verdict_m_fail": prudent_verdict,
            "prudent_trials": prudent_stats.trials,
            "prudent_failures": prudent_stats.failures,
            "prudent_log_e": prudent_stats.log_e,
            "prudent_e_value": prudent_stats.e_value,
            "prudent_crossed": prudent_stats.crossed,
            "prudent_first_crossing_step": prudent_stats.first_crossing_step,
            "verdict_changed": verdict_changed,
            "claim_limited": claim_limited,
            "declared_claim_scope": declared_claim_scope,
            "effective_claim_scope": effective_scope,
            "explanation": explanation,
        }

    return {
        "schema_version": VERDICT_SCHEMA_VERSION,
        "verdict": verdict,
        "owner_decision": None,
        "action_authority": "none",
        "disposition": "ephemeral",
        "family_id": policy["family_id"],
        "family_registry_ref": policy["family_registry_ref"],
        "policy_digest": policy_digest,
        "rule": {
            "rule_id": spec.rule_id,
            "null_threshold": spec.null_threshold,
            "alternative_q": spec.alternative_q,
            "alpha": spec.alpha,
            "threshold_e": spec.threshold_e,
            "log_threshold": spec.log_threshold,
        },
        "ledger": {
            "total_entries": total_entries,
            "trial_entries": trial_entries,
            "admissible_trials": stats_obj.trials,
            "unobservable_trials": unobservable_trials,
            "invalidation_entries": invalidation_entries,
            "stop_entries": stop_entries,
            "head_sequence": head_sequence,
            "head_hash": head_hash,
            "chain_valid": chain_valid,
        },
        "checkpoint": cp_info,
        "statistics": statistics_payload,
        "observation": observation_payload,
        "sensitivity": sensitivity_payload,
        "assignment": assignment_payload,
        "stopping": stopping,
        "diagnostics": diagnostics,
        "assumptions": {
            "policy_assumptions": assumptions,
            "e_process_assumptions": spec.assumptions_record(),
        },
        "limitations": limitations,
    }


def _validate_trial_entry(
    *,
    entry: dict[str, Any],
    seq_ref: int,
    trial_index: int,
    expected_lineage: dict[str, Any],
    sampling_plan: dict[str, Any],
    assumptions: dict[str, Any],
    authorized_attestors: set[str],
    stop_rules: dict[str, Any],
    obs_policy: dict[str, Any] | None,
    manifest_index: dict[str, int] | None,
    use_prefix_order: bool,
    attempt_deadline_s: float | None,
    manifest_deadline_at: str | None,
    deadline_action: str | None,
    seen_attempts: dict[str, int],
    attempt_by_seq: dict[int, str],
    seen_units: dict[str, int],
    seen_seeds: dict[str, int],
    seen_clusters: dict[str, int],
    eproc: BernoulliLikelihoodRatioEProcess | None,
    prudent_eproc: BernoulliLikelihoodRatioEProcess | None,
    crossed_before_current: bool,
    diagnostics: list[dict[str, Any]],
) -> int | None:
    keys = set(entry.keys())
    missing = sorted(_TRIAL_REQUIRED_KEYS - keys)
    extra = sorted(keys - _TRIAL_ALLOWED_KEYS)
    if missing or extra:
        diagnostics.append(
            _diag(
                "invalid_trial_schema",
                "error",
                seq_ref,
                f"trial keys mismatch: missing={missing} extra={extra}",
            )
        )
        return None

    if entry["invalidation_reason"] is not None:
        diagnostics.append(
            _diag(
                "inline_invalidation_forbidden",
                "error",
                seq_ref,
                "trial entries must keep invalidation_reason=null; append an invalidation entry instead",
            )
        )

    if "source_adapter" in entry:
        sa = entry["source_adapter"]
        if sa is not None and (not isinstance(sa, str) or sa not in _ALLOWED_ADAPTERS):
            diagnostics.append(
                _diag(
                    "invalid_source_adapter",
                    "error",
                    seq_ref,
                    f"source_adapter must be one of {sorted(_ALLOWED_ADAPTERS)} or null, got {sa!r}",
                )
            )

    if "outcome_origin" in entry:
        oo = entry["outcome_origin"]
        if oo is not None and (not isinstance(oo, str) or oo not in _ALLOWED_OUTCOME_ORIGINS):
            diagnostics.append(
                _diag(
                    "invalid_outcome_origin",
                    "error",
                    seq_ref,
                    f"outcome_origin must be one of {sorted(_ALLOWED_OUTCOME_ORIGINS)} or null, got {oo!r}",
                )
            )

    attempt_id = entry["attempt_id"]
    if not _is_nonempty_str(attempt_id):
        diagnostics.append(_diag("invalid_attempt_id", "error", seq_ref, "attempt_id must be a non-empty string"))
    else:
        if attempt_id in seen_attempts:
            diagnostics.append(
                _diag(
                    "duplicate_attempt_id",
                    "error",
                    seq_ref,
                    f"attempt_id {attempt_id!r} already recorded at sequence {seen_attempts[attempt_id]}",
                )
            )
        else:
            seen_attempts[attempt_id] = seq_ref
            attempt_by_seq[seq_ref] = attempt_id

    assigned_idx: int | None = None
    unit_id = entry["unit_id"]
    if not _is_nonempty_str(unit_id):
        diagnostics.append(_diag("invalid_unit_id", "error", seq_ref, "unit_id must be a non-empty string"))
    elif unit_id in seen_units:
        diagnostics.append(
            _diag(
                "duplicate_unit_id",
                "error",
                seq_ref,
                f"unit_id {unit_id!r} replayed (first seen at sequence {seen_units[unit_id]})",
            )
        )
    else:
        seen_units[unit_id] = seq_ref
        if manifest_index is not None:
            if unit_id not in manifest_index:
                diagnostics.append(
                    _diag(
                        "unassigned_unit_id",
                        "error",
                        seq_ref,
                        f"unit_id {unit_id!r} is not in pre-registered sampling_plan.assignment_manifest",
                    )
                )
            else:
                assigned_idx = manifest_index[unit_id]

    if "assigned_index" in entry and entry["assigned_index"] is not None:
        aidx = entry["assigned_index"]
        if not _is_strict_int(aidx) or aidx < 0:
            diagnostics.append(
                _diag("invalid_assigned_index", "error", seq_ref, f"assigned_index must be integer >= 0: {aidx!r}")
            )
        elif assigned_idx is not None and aidx != assigned_idx:
            diagnostics.append(
                _diag(
                    "assigned_index_mismatch",
                    "error",
                    seq_ref,
                    f"assigned_index {aidx} != manifest index {assigned_idx} for unit_id {unit_id!r}",
                )
            )

    # Optional timing / deadline validation
    dispatched_at = entry.get("dispatched_at")
    elapsed_seconds = entry.get("elapsed_seconds")
    computed_elapsed: float | None = None
    if dispatched_at is not None:
        if not _is_valid_utc_timestamp(dispatched_at):
            diagnostics.append(
                _diag(
                    "invalid_dispatched_at",
                    "error",
                    seq_ref,
                    f"dispatched_at must be a valid UTC RFC3339 Z timestamp: {dispatched_at!r}",
                )
            )
        elif _is_valid_utc_timestamp(entry.get("recorded_at")):
            delta = (_parse_utc_timestamp(entry["recorded_at"]) - _parse_utc_timestamp(dispatched_at)).total_seconds()
            if delta < 0.0:
                diagnostics.append(
                    _diag(
                        "invalid_dispatched_at",
                        "error",
                        seq_ref,
                        f"dispatched_at ({dispatched_at}) is later than recorded_at ({entry['recorded_at']})",
                    )
                )
            else:
                computed_elapsed = delta
    if elapsed_seconds is not None:
        if not _is_strict_number(elapsed_seconds) or float(elapsed_seconds) < 0.0:
            diagnostics.append(
                _diag(
                    "invalid_elapsed_seconds",
                    "error",
                    seq_ref,
                    f"elapsed_seconds must be a finite number >= 0: {elapsed_seconds!r}",
                )
            )
        else:
            computed_elapsed = float(elapsed_seconds)

    # Seed policy validation
    seed = entry["seed"]
    if not (_is_strict_int(seed) or _is_nonempty_str(seed)):
        diagnostics.append(_diag("invalid_seed", "error", seq_ref, f"seed must be integer or non-empty string: {seed!r}"))
    else:
        seed_key = f"{type(seed).__name__}:{seed}"
        sp_mode = sampling_plan["seed_policy"]
        if sp_mode == "unique_per_trial":
            if seed_key in seen_seeds:
                diagnostics.append(
                    _diag(
                        "duplicate_seed_violation",
                        "error",
                        seq_ref,
                        f"seed {seed!r} reused (first seen at sequence {seen_seeds[seed_key]}) under unique_per_trial",
                    )
                )
            else:
                seen_seeds[seed_key] = seq_ref
        elif sp_mode == "deterministic_schedule":
            expected_seeds = sampling_plan.get("expected_seeds") or []
            sched_idx = assigned_idx if (use_prefix_order and assigned_idx is not None) else trial_index
            if sched_idx >= len(expected_seeds) or expected_seeds[sched_idx] != seed:
                expected_val = expected_seeds[sched_idx] if sched_idx < len(expected_seeds) else "<exhausted>"
                diagnostics.append(
                    _diag(
                        "seed_schedule_mismatch",
                        "error",
                        seq_ref,
                        f"trial index {sched_idx} seed {seed!r} != scheduled {expected_val!r}",
                    )
                )

    # Cluster deduplication
    cluster_id = entry["cluster_id"]
    if cluster_id is not None and not _is_nonempty_str(cluster_id):
        diagnostics.append(_diag("invalid_cluster_id", "error", seq_ref, "cluster_id must be non-empty string or null"))
    elif sampling_plan["require_unique_cluster_id"]:
        if cluster_id is None:
            diagnostics.append(
                _diag(
                    "missing_cluster_id",
                    "error",
                    seq_ref,
                    "cluster_id is required when sampling_plan.require_unique_cluster_id is true",
                )
            )
        elif cluster_id in seen_clusters:
            diagnostics.append(
                _diag(
                    "duplicate_cluster_id",
                    "error",
                    seq_ref,
                    f"cluster_id {cluster_id!r} duplicated (first seen at sequence {seen_clusters[cluster_id]})",
                )
            )
        else:
            seen_clusters[cluster_id] = seq_ref

    # Lineage pinning verification
    lineage = entry["lineage"]
    if not isinstance(lineage, dict) or set(lineage.keys()) != set(_LINEAGE_PIN_FIELDS):
        diagnostics.append(
            _diag("invalid_lineage_schema", "error", seq_ref, "trial lineage object keys do not match schema")
        )
    else:
        for field in _LINEAGE_PIN_FIELDS:
            if lineage[field] != expected_lineage[field]:
                diagnostics.append(
                    _diag(
                        f"lineage_mismatch:{field}",
                        "error",
                        seq_ref,
                        f"lineage.{field} drift: observed {lineage[field]!r} != pinned {expected_lineage[field]!r}",
                    )
                )

    # Protocol & independence attestation
    pa = entry["protocol_attestation"]
    if not isinstance(pa, dict) or set(pa.keys()) != {"status", "attested_by", "sampling_plan_id"}:
        diagnostics.append(
            _diag("invalid_protocol_attestation", "error", seq_ref, "malformed protocol_attestation object")
        )
    else:
        if pa["sampling_plan_id"] != sampling_plan["plan_id"]:
            diagnostics.append(
                _diag(
                    "sampling_plan_mismatch",
                    "error",
                    seq_ref,
                    f"sampling_plan_id {pa['sampling_plan_id']!r} != pinned {sampling_plan['plan_id']!r}",
                )
            )
        if pa["status"] != "attested_iid":
            diagnostics.append(
                _diag(
                    "protocol_assumption_violated",
                    "error",
                    seq_ref,
                    f"protocol_attestation.status is {pa['status']!r} (required 'attested_iid')",
                )
            )
        if assumptions["require_attested_protocol"]:
            attestor = pa["attested_by"]
            if not _is_nonempty_str(attestor) or attestor not in authorized_attestors:
                diagnostics.append(
                    _diag(
                        "unauthorized_or_missing_attestor",
                        "error",
                        seq_ref,
                        f"protocol attestor {attestor!r} is not in policy authorized_attestors",
                    )
                )

    # Outcome handling + observation_policy / deadline consistency
    outcome = entry["outcome"]
    unobs_reason = entry["unobservable_reason"]
    origin = entry.get("outcome_origin")
    if outcome is None:
        if not _is_nonempty_str(unobs_reason):
            diagnostics.append(
                _diag(
                    "missing_unobservable_reason",
                    "error",
                    seq_ref,
                    "outcome=null requires a non-empty unobservable_reason",
                )
            )
        if isinstance(obs_policy, dict) and origin in ("timeout", "runner_error", "scorer_error"):
            mkey = {"timeout": "on_timeout", "runner_error": "on_runner_error", "scorer_error": "on_scorer_error"}[origin]
            if obs_policy[mkey] == "failure":
                diagnostics.append(
                    _diag(
                        "observation_policy_mismatch",
                        "error",
                        seq_ref,
                        f"trial with outcome_origin={origin!r} recorded outcome=null, but policy {mkey}='failure'",
                    )
                )
        if prudent_eproc is not None:
            prudent_eproc.update(1)
    elif isinstance(outcome, bool) or outcome not in (0, 1):
        diagnostics.append(
            _diag("invalid_outcome", "error", seq_ref, f"outcome must be 0, 1, or null; got {outcome!r}")
        )
    else:
        if unobs_reason is not None:
            diagnostics.append(
                _diag(
                    "unexpected_unobservable_reason",
                    "error",
                    seq_ref,
                    "unobservable_reason must be null when outcome is 0 or 1",
                )
            )
        if isinstance(obs_policy, dict) and origin in ("timeout", "runner_error", "scorer_error"):
            mkey = {"timeout": "on_timeout", "runner_error": "on_runner_error", "scorer_error": "on_scorer_error"}[origin]
            if obs_policy[mkey] == "unobservable" or outcome != 1:
                diagnostics.append(
                    _diag(
                        "observation_policy_mismatch",
                        "error",
                        seq_ref,
                        f"trial with outcome_origin={origin!r} recorded outcome={outcome!r}, incompatible with policy {mkey}={obs_policy[mkey]!r}",
                    )
                )
        if eproc is not None:
            if crossed_before_current and not stop_rules["allow_entries_after_crossing"]:
                diagnostics.append(
                    _diag(
                        "entries_after_crossing_disallowed",
                        "error",
                        seq_ref,
                        "admissible trial recorded after threshold crossing with allow_entries_after_crossing=false",
                    )
                )
            eproc.update(outcome)
        if prudent_eproc is not None:
            prudent_eproc.update(outcome)

    # Enforce deadline coding consistency on recorded trials
    deadline_expired = False
    if attempt_deadline_s is not None and computed_elapsed is not None and computed_elapsed > float(attempt_deadline_s):
        deadline_expired = True
    if (
        manifest_deadline_at is not None
        and _is_valid_utc_timestamp(entry.get("recorded_at"))
        and _parse_utc_timestamp(entry["recorded_at"]) > _parse_utc_timestamp(manifest_deadline_at)
    ):
        deadline_expired = True
    if deadline_expired and deadline_action is not None:
        expected_ok = (outcome == 1) if deadline_action == "failure" else (outcome is None)
        if not expected_ok:
            diagnostics.append(
                _diag(
                    "deadline_violation",
                    "error",
                    seq_ref,
                    f"trial exceeded pre-registered deadline but recorded outcome={outcome!r} "
                    f"(expected {'outcome=1' if deadline_action == 'failure' else 'outcome=null'})",
                )
            )

    return assigned_idx


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def _closure_label(verdict: str, stopping: dict[str, Any]) -> str | None:
    if verdict != "prosegui":
        return None
    if stopping.get("closed"):
        reason = stopping.get("stop_reason") or "closed"
        return f"chiuso senza superamento: {reason}"
    return "continua"


def render_brief(verdict_doc: dict[str, Any]) -> str:
    """Compact <= 1.2 KiB brief card optimized for LLM and PR consumption."""
    v = verdict_doc["verdict"]
    r = verdict_doc["rule"]
    l = verdict_doc["ledger"]
    s = verdict_doc["statistics"]
    st = verdict_doc["stopping"]
    cp = verdict_doc["checkpoint"]
    obs = verdict_doc.get("observation") or {}
    sens = verdict_doc.get("sensitivity")
    asgn = verdict_doc.get("assignment")
    pol_assump = verdict_doc.get("assumptions", {}).get("policy_assumptions", {})
    errors = [d for d in verdict_doc["diagnostics"] if d["severity"] == "error"]

    label = _closure_label(v, st)
    v_disp = f"{v} ({label})" if label is not None else v
    cp_state = "verified" if cp["verified"] else ("failed" if cp["provided"] else "not_provided")
    tail_disp = cp["unanchored_tail_len"] if cp["unanchored_tail_len"] is not None else "n/a"

    def _build_lines(unit_lim: int, pop_lim: int) -> list[str]:
        unit_s = _clip(str(pol_assump.get("sampling_unit", "n/a")), unit_lim)
        pop_s = _clip(str(pol_assump.get("population", "n/a")), pop_lim)
        claim_s = obs.get("claim_scope", "evaluable_responses_only")
        lines = [
            f"riskweir verdict: {v_disp} | family={verdict_doc['family_id']} | owner_decision=null | action_authority=none",
            f"policy={verdict_doc['policy_digest']} | rule={r['rule_id']} (theta0={r['null_threshold']}, q={r['alternative_q']}, alpha={r['alpha']}, 1/alpha={r['threshold_e']:.4g})",
            f"scope: unit={unit_s} | population={pop_s} | claim={claim_s}",
            f"ledger: entries={l['total_entries']} admissible={l['admissible_trials']} unobservable={l['unobservable_trials']} head={l['head_sequence']}:{l['head_hash'][:19]} chain_valid={str(l['chain_valid']).lower()} checkpoint={cp_state} head_anchored={str(cp['head_anchored']).lower()} unanchored_tail={tail_disp}",
        ]
        if s is not None:
            e_disp = f"{s['e_value']:.4f}" if s["e_value"] is not None else f"exp({s['log_e']:.4f})"
            rate_disp = f"{s['observed_failure_rate']:.4f}" if s["observed_failure_rate"] is not None else "n/a"
            lines.append(
                f"stats: failures={s['failures']}/{s['admissible_trials']} (rate={rate_disp}) | E_t={e_disp} (log_e={s['log_e']:.4f} vs log_thresh={r['log_threshold']:.4f}) | first_crossing={st['first_crossing_step']} | can_continue={str(st['can_continue']).lower()} stop_reason={st['stop_reason']}"
            )
        if sens is not None and sens.get("unobservable_trials", 0) > 0:
            ef = (
                f"{sens['prudent_e_value']:.4f}"
                if sens["prudent_e_value"] is not None
                else f"exp({sens['prudent_log_e']:.4f})"
            )
            lines.append(
                f"sensitivity(M_fail): verdict={sens['prudent_verdict_m_fail']} E_fail={ef} changed={str(sens['verdict_changed']).lower()} claim_limited={str(sens['claim_limited']).lower()}"
            )
        if asgn is not None:
            lines.append(
                f"assignment: order={asgn['evaluation_order']} prefix={asgn['evaluated_prefix_len']}/{asgn['manifest_size']} queued={asgn['queued_out_of_order_trials']} pending={asgn['pending_assigned_units']} gap={asgn['blocking_gap_unit_id']}"
            )
        if errors:
            codes = ", ".join(f"{e['code']}@{e['sequence']}" if e["sequence"] is not None else e["code"] for e in errors[:5])
            suffix = f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""
            lines.append(f"incomparability_reasons: {codes}{suffix}")
        return lines

    for unit_lim, pop_lim in ((52, 64), (32, 40), (20, 24)):
        rendered = "\n".join(_build_lines(unit_lim, pop_lim)) + "\n"
        if len(rendered.encode("utf-8")) <= 1200:
            return rendered
    return rendered


def render_markdown(verdict_doc: dict[str, Any]) -> str:
    """Deterministic Markdown evaluation report."""
    v = verdict_doc["verdict"]
    r = verdict_doc["rule"]
    l = verdict_doc["ledger"]
    s = verdict_doc["statistics"]
    st = verdict_doc["stopping"]
    cp = verdict_doc["checkpoint"]
    obs = verdict_doc.get("observation") or {}
    sens = verdict_doc.get("sensitivity")
    asgn = verdict_doc.get("assignment")
    pol_assump = verdict_doc.get("assumptions", {}).get("policy_assumptions", {})

    label = _closure_label(v, st)
    title_suffix = f" ({label})" if label is not None else ""
    out: list[str] = [
        f"# Riskweir Evaluation Report — `{v}`{title_suffix}",
        "",
        f"- **Family:** `{verdict_doc['family_id']}` (registry: `{verdict_doc['family_registry_ref']}`)",
        f"- **Policy digest:** `{verdict_doc['policy_digest']}`",
        f"- **Rule:** `{r['rule_id']}` — $H_0: p_{{\\text{{failure}}}} \\ge {r['null_threshold']}$, $q = {r['alternative_q']}$, $\\alpha = {r['alpha']}$, threshold $1/\\alpha = {r['threshold_e']:.6g}$ ($\\log(1/\\alpha) = {r['log_threshold']:.6f}$)",
        f"- **Sampling unit:** {pol_assump.get('sampling_unit', 'n/a')}",
        f"- **Target population:** {pol_assump.get('population', 'n/a')}",
        f"- **Claim scope:** `{obs.get('claim_scope', 'evaluable_responses_only')}` (policy_explicit=`{str(bool(obs.get('policy_explicit'))).lower()}`)",
        f"- **Authority:** `owner_decision: null`, `action_authority: \"none\"`, `disposition: \"ephemeral\"`",
    ]
    if v == "prosegui" and st.get("closed"):
        out.append(
            f"- **Closure status:** `chiuso senza superamento` (`{st['stop_reason']}`) — decision family is closed; do not collect additional trials."
        )
    elif v == "prosegui":
        out.append("- **Closure status:** `continua` — decision family remains open for additional pre-registered trials.")

    cp_disp = "verified" if cp["verified"] else ("FAILED" if cp["provided"] else "not_provided")
    tail_disp = cp["unanchored_tail_len"] if cp["unanchored_tail_len"] is not None else "n/a"
    out.extend(
        [
            "",
            "## Ledger & Integrity",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Total entries | `{l['total_entries']}` |",
            f"| Trial entries (admissible / unobservable) | `{l['trial_entries']}` (`{l['admissible_trials']}` / `{l['unobservable_trials']}`) |",
            f"| Invalidation / Stop entries | `{l['invalidation_entries']}` / `{l['stop_entries']}` |",
            f"| Ledger head | `seq={l['head_sequence']}`, `{l['head_hash']}` |",
            f"| Hash chain valid (prefix integrity) | `{str(l['chain_valid']).lower()}` |",
            f"| External checkpoint | `{cp_disp}` (anchored seq=`{cp['anchored_sequence']}`) |",
            f"| Head anchored / Unanchored tail (freshness) | `head_anchored={str(cp['head_anchored']).lower()}`, `unanchored_tail_len={tail_disp}` |",
            "",
        ]
    )

    if s is not None:
        e_disp = f"{s['e_value']:.6f}" if s["e_value"] is not None else f"exp({s['log_e']:.6f})"
        max_e_disp = f"{s['max_e_value']:.6f}" if s["max_e_value"] is not None else f"exp({s['max_log_e']:.6f})"
        rate_disp = f"{s['observed_failure_rate']:.6f}" if s["observed_failure_rate"] is not None else "n/a"
        out.extend(
            [
                "## Sequential Statistics (`bernoulli_lr_v1`)",
                "",
                "| Metric | Value |",
                "|---|---|",
                f"| Admissible trials | `{s['admissible_trials']}` |",
                f"| Failures / Successes | `{s['failures']}` / `{s['successes']}` (rate `{rate_disp}`) |",
                f"| Current $E_t$ / $\\log E_t$ | `{e_disp}` / `{s['log_e']:.6f}` |",
                f"| Running max $E_t$ / $\\log E_t$ | `{max_e_disp}` / `{s['max_log_e']:.6f}` |",
                f"| First crossing step | `{st['first_crossing_step']}` |",
                f"| Can continue | `{str(st['can_continue']).lower()}` (`stop_reason={st['stop_reason']}`) |",
                "",
            ]
        )
    else:
        out.extend(
            [
                "## Sequential Statistics",
                "",
                "Withheld (`null`): ledger, lineage, checkpoint, or statistical assumptions failed verification (`incomparabile`).",
                "",
            ]
        )

    if sens is not None:
        ef_disp = (
            f"{sens['prudent_e_value']:.6f}"
            if sens["prudent_e_value"] is not None
            else f"exp({sens['prudent_log_e']:.6f})"
        )
        oc = obs.get("origin_counts") or {}
        me = oc.get("model_evaluation") or {}
        to = oc.get("timeout") or {}
        re_c = oc.get("runner_error") or {}
        se = oc.get("scorer_error") or {}
        out.extend(
            [
                "## Observation Contract & Missingness Sensitivity (`M_null` vs `M_fail`)",
                "",
                f"- **Origin breakdown:** model_eval=`{me.get('successes', 0)} pass / {me.get('failures', 0)} fail`, "
                f"timeout=`{to.get('failures', 0)} fail / {to.get('unobservable', 0)} null`, "
                f"runner_error=`{re_c.get('failures', 0)} fail / {re_c.get('unobservable', 0)} null`, "
                f"scorer_error=`{se.get('failures', 0)} fail / {se.get('unobservable', 0)} null`",
                f"- **Primary (`M_null`):** `{sens['primary_verdict_m_null']}`",
                f"- **Prudent (`M_fail`, null -> failure):** `{sens['prudent_verdict_m_fail']}` "
                f"(`failures={sens['prudent_failures']}/{sens['prudent_trials']}`, `E_fail={ef_disp}`)",
                f"- **Verdict changed / Claim limited:** `{str(sens['verdict_changed']).lower()}` / `{str(sens['claim_limited']).lower()}` "
                f"(effective scope: `{sens['effective_claim_scope']}`)",
                f"- **Explanation:** {sens['explanation']}",
                "",
            ]
        )

    if asgn is not None:
        out.extend(
            [
                "## Assignment Manifest & Prefix Completeness",
                "",
                f"- **Evaluation order:** `{asgn['evaluation_order']}` (manifest size: `{asgn['manifest_size']}`)",
                f"- **Evaluated complete prefix:** `{asgn['evaluated_prefix_len']}` | **Queued out-of-order:** `{asgn['queued_out_of_order_trials']}` | **Pending missing:** `{asgn['pending_assigned_units']}`",
                f"- **Blocking gap unit:** `{asgn['blocking_gap_unit_id']}` (index `{asgn['blocking_gap_index']}`)",
                "",
            ]
        )

    out.append("## Diagnostics")
    out.append("")
    if not verdict_doc["diagnostics"]:
        out.append("- None.")
    else:
        for d in verdict_doc["diagnostics"]:
            seq_tag = f"seq {d['sequence']}" if d["sequence"] is not None else "family"
            out.append(f"- **[{d['severity']}] `{d['code']}`** ({seq_tag}): {d['message']}")
    out.append("")
    out.append("## Limitations")
    out.append("")
    for lim in verdict_doc["limitations"]:
        out.append(f"- {lim}")
    out.append("")
    return "\n".join(out)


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
