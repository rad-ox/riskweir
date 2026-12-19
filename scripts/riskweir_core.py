"""Riskweir deterministic command implementations (Slice 1 — 28 ALPHA core facade).

Standalone Python 3.11+ stdlib tool for anytime-valid sequential statistical evaluation
over append-only hash-chained ledgers. Zero `.drift/` dependencies.

This module is a backwards-compatible facade re-exporting cohesive core modules:
  - `riskweir_policy`: policy/checkpoint schemas, constants, validation, loaders
  - `riskweir_ledger`: hash-chained ledger evaluation and trial validation
  - `riskweir_render`: incomparability remediation, brief card, and Markdown renderers
  - `riskweir_ingest`: OS-locked ledger helpers, adapter parsers, chained line builders
  - `riskweir_cli_cmds`: Free CLI command handlers and rough pre-run estimate calculator

Exit codes:
  0: soglia_superata (valid crossing reached; epistemic only, owner_decision: null)
     or validate-policy / checkpoint / ingest / record-event succeeded
  1: prosegui (admissible evidence, threshold not yet crossed; check can_continue)
  2: incomparabile (integrity, checkpoint, lineage, sampling, or assumption violation)
  3: CLI usage, IO, or malformed policy/config error
"""

from __future__ import annotations

from riskweir_cli_cmds import (
    _cmd_checkpoint,
    _cmd_doctor,
    _cmd_estimate,
    _cmd_evaluate,
    _cmd_ingest,
    _cmd_record_event,
    _cmd_validate_policy,
    _cmd_verify,
    _log_normal_cdf,
    _normal_cdf,
    _rough_brownian_crossing_prob,
    compute_rough_estimate,
)
from riskweir_ingest import (
    _apply_ingest_deadline,
    _build_chained_trial_lines,
    _extract_dotted,
    _extract_timing,
    _first_present,
    _locked_ledger,
    _parse_ingest_records,
    _utc_now_iso,
)
from riskweir_ledger import (
    _diag,
    _empty_origin_counts,
    _expected_trial_lineage,
    _record_origin_count,
    _validate_trial_entry,
    evaluate_ledger,
)
from riskweir_policy import (
    CHECKPOINT_SCHEMA_VERSION,
    POLICY_SCHEMA_VERSION,
    RUN_SCHEMA_VERSION,
    VERDICT_SCHEMA_VERSION,
    LedgerIntegrityError,
    PolicyError,
    _ALLOWED_ADAPTERS,
    _ALLOWED_CLAIM_SCOPES,
    _ALLOWED_ERROR_ACTIONS,
    _ALLOWED_EVAL_ORDERS,
    _ALLOWED_OUTCOME_ORIGINS,
    _DIGEST_PIN_FIELDS,
    _FAMILY_ID_RE,
    _IMMUTABLE_DIGEST_RE,
    _INVALIDATION_KEYS,
    _LINEAGE_PIN_ALL_KEYS,
    _LINEAGE_PIN_FIELDS,
    _POLICY_ALLOWED_KEYS,
    _POLICY_REQUIRED_KEYS,
    _SHA256_RE,
    _STOP_KEYS,
    _TRIAL_ALLOWED_KEYS,
    _TRIAL_REQUIRED_KEYS,
    _UTC_TS_RE,
    _apply_observation_policy,
    _check_exact_keys,
    _classify_error_origin,
    _effective_deadline_action,
    _effective_evaluation_order,
    _is_nonempty_str,
    _is_strict_int,
    _is_strict_number,
    _is_valid_utc_timestamp,
    _parse_utc_timestamp,
    load_checkpoint,
    load_policy,
    validate_checkpoint_dict,
    validate_policy_dict,
)
from riskweir_render import (
    _clip,
    _closure_label,
    incomparability_remediation,
    render_brief,
    render_markdown,
    summarize_exclusions,
)

__all__ = [
    "CHECKPOINT_SCHEMA_VERSION",
    "POLICY_SCHEMA_VERSION",
    "RUN_SCHEMA_VERSION",
    "VERDICT_SCHEMA_VERSION",
    "LedgerIntegrityError",
    "PolicyError",
    "compute_rough_estimate",
    "evaluate_ledger",
    "incomparability_remediation",
    "load_checkpoint",
    "load_policy",
    "render_brief",
    "render_markdown",
    "summarize_exclusions",
    "validate_checkpoint_dict",
    "validate_policy_dict",
    "_cmd_checkpoint",
    "_cmd_doctor",
    "_cmd_estimate",
    "_cmd_evaluate",
    "_cmd_ingest",
    "_cmd_record_event",
    "_cmd_validate_policy",
    "_cmd_verify",
]
