"""Riskweir policy and checkpoint schemas, validation primitives, and loaders (Free core)."""

from __future__ import annotations

from datetime import datetime
import json
import math
from pathlib import Path
import re
from typing import Any

from eprocess import (
    DuplicateKeyError,
    EProcessSpec,
    RULE_ID,
    RiskweirMathError,
    canonical_digest,
    loads_strict_json,
)

POLICY_SCHEMA_VERSION = "riskweir.policy/1"
RUN_SCHEMA_VERSION = "riskweir.run/1"
VERDICT_SCHEMA_VERSION = "riskweir.verdict/1"
CHECKPOINT_SCHEMA_VERSION = "riskweir.checkpoint/1"

_FAMILY_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
_ADAPTER_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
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
_POLICY_ALLOWED_KEYS = _POLICY_REQUIRED_KEYS | {"description", "observation_policy", "allowed_source_adapters"}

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


def _effective_allowed_adapters(policy: dict[str, Any]) -> frozenset[str]:
    if "allowed_source_adapters" in policy:
        return frozenset(policy["allowed_source_adapters"])
    return _ALLOWED_ADAPTERS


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
    if "allowed_source_adapters" in policy:
        adapters = policy["allowed_source_adapters"]
        if not isinstance(adapters, list) or not adapters:
            raise PolicyError("allowed_source_adapters must be a non-empty list of adapter identifiers")
        if len(set(adapters)) != len(adapters):
            raise PolicyError("allowed_source_adapters must not contain duplicates")
        for item in adapters:
            if not isinstance(item, str) or not _ADAPTER_ID_RE.match(item):
                raise PolicyError(f"invalid allowed_source_adapters entry: {item!r}")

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
