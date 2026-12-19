"""Riskweir append-only ledger verification and anytime-valid evaluation engine (Free core)."""

from __future__ import annotations

import json
import math
from typing import Any

from eprocess import (
    BernoulliLikelihoodRatioEProcess,
    DuplicateKeyError,
    EProcessSpec,
    GENESIS_PREV_HASH,
    compute_entry_hash,
    loads_strict_json,
)
from riskweir_policy import (
    PolicyError,
    RUN_SCHEMA_VERSION,
    VERDICT_SCHEMA_VERSION,
    _ALLOWED_ADAPTERS,
    _ALLOWED_OUTCOME_ORIGINS,
    _INVALIDATION_KEYS,
    _LINEAGE_PIN_FIELDS,
    _SHA256_RE,
    _STOP_KEYS,
    _TRIAL_ALLOWED_KEYS,
    _TRIAL_REQUIRED_KEYS,
    _effective_allowed_adapters,
    _effective_deadline_action,
    _effective_evaluation_order,
    _is_nonempty_str,
    _is_strict_int,
    _is_strict_number,
    _is_valid_utc_timestamp,
    _parse_utc_timestamp,
)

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
                allowed_adapters=_effective_allowed_adapters(policy),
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
    allowed_adapters: frozenset[str],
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
        if sa is not None and (not isinstance(sa, str) or sa not in allowed_adapters):
            diagnostics.append(
                _diag(
                    "invalid_source_adapter",
                    "error",
                    seq_ref,
                    f"source_adapter must be one of {sorted(allowed_adapters)} or null, got {sa!r}",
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
