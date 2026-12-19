"""Riskweir diagnostic exclusion remediation, brief card, and Markdown renderers (Free core)."""

from __future__ import annotations

from typing import Any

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


def incomparability_remediation(code: str) -> tuple[str, str, str]:
    """Map an error diagnostic code to (category, explicit_reason, next_action)."""
    if code.startswith("lineage_mismatch:") or code in {
        "family_id_mismatch",
        "policy_digest_mismatch",
        "checkpoint_family_mismatch",
        "checkpoint_policy_mismatch",
        "invalid_lineage_schema",
    }:
        return (
            "family_identity_or_lineage_changed",
            "Family identity, policy digest, or pinned lineage changed",
            "Open a new pre-registered family_id with a fresh eval-policy.json and append-only ledger; "
            "do not mix changed model/prompt/dataset/scorer versions or reset alpha in the existing family.",
        )
    if code in {
        "duplicate_attempt_id",
        "duplicate_unit_id",
        "duplicate_seed_violation",
        "duplicate_cluster_id",
        "duplicate_json_key",
        "seed_schedule_mismatch",
        "unassigned_unit_id",
        "assigned_index_mismatch",
    }:
        return (
            "duplicate_or_replay",
            "Duplicate attempt/unit/seed/cluster or unassigned unit replay",
            "Deduplicate inputs and verify unique unit_id/seed/cluster assignment with 'riskweir ingest --dry-run' "
            "into a clean family; never delete or rewrite existing ledger rows.",
        )
    if code in {
        "protocol_assumption_violated",
        "unauthorized_or_missing_attestor",
        "sampling_plan_mismatch",
        "invalid_protocol_attestation",
        "missing_cluster_id",
    }:
        return (
            "sampling_unit_or_correlation_undefensible",
            "Sampling unit or IID independence assumption is unattested or correlated",
            "Establish an independent sampling unit with an authorized protocol attestor under a new policy, "
            "or aggregate correlated replicates per task/cluster (or use Pro 'paired' for matched task replicates).",
        )
    if code in {
        "entries_after_crossing_disallowed",
        "entries_after_futility_stop",
        "entries_after_max_trials",
        "entries_after_stop",
        "stop_after_crossing",
        "unobservable_count_exceeded",
        "unobservable_rate_exceeded",
        "observation_policy_mismatch",
        "deadline_violation",
        "missing_unobservable_reason",
        "unexpected_unobservable_reason",
    }:
        return (
            "stop_observation_or_missingness_violation",
            "Stopping rule, observation policy, deadline, or missingness cap violated",
            "Respect family closure and pre-registered timeout/missingness limits; open a new family with "
            "revised stop_rules or observation_policy before collecting additional trials.",
        )
    if code in {
        "hash_chain_broken",
        "entry_hash_tampered",
        "sequence_order_violation",
        "checkpoint_truncated_ledger",
        "checkpoint_hash_mismatch",
        "checkpoint_required_missing",
        "retroactive_invalidation",
        "inline_invalidation_forbidden",
        "blank_ledger_line",
        "malformed_json",
        "invalid_entry_type",
        "invalid_schema_version",
        "invalid_prev_hash",
        "invalid_entry_hash",
        "invalid_timestamp",
        "invalid_invalidation_target",
        "missing_invalidation_reason",
        "unknown_entry_type",
        "invalid_trial_schema",
        "invalid_source_adapter",
        "invalid_outcome_origin",
        "invalid_attempt_id",
        "invalid_unit_id",
        "invalid_assigned_index",
        "invalid_dispatched_at",
        "invalid_elapsed_seconds",
        "invalid_seed",
        "invalid_cluster_id",
        "invalid_outcome",
        "invalid_stop_kind",
        "missing_stop_reason",
    }:
        return (
            "ledger_integrity_or_revocation",
            "Ledger integrity, checkpoint continuity, or retroactive invalidation violated",
            "Restore the intact ledger matching the protected external checkpoint (or anchor the revocation head "
            "and open a new family); never truncate or edit history.",
        )
    return (
        "other_incomparability",
        "Non-comparable session diagnostic",
        "Inspect the diagnostic error, fix inputs or pre-registered policy, and open a new family.",
    )


def summarize_exclusions(verdict_doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Build structured exclusion entries (reason + next action) for every error diagnostic."""
    family_id = verdict_doc.get("family_id", "unknown")
    items: list[dict[str, Any]] = []
    for diag in verdict_doc.get("diagnostics", []):
        if diag.get("severity") != "error":
            continue
        code = str(diag["code"])
        category, reason, next_action = incomparability_remediation(code)
        items.append(
            {
                "family_id": family_id,
                "sequence": diag.get("sequence"),
                "code": code,
                "category": category,
                "reason": reason,
                "message": str(diag.get("message", "")),
                "next_action": next_action,
            }
        )
    return items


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
    exclusions = summarize_exclusions(verdict_doc)

    label = _closure_label(v, st)
    v_disp = f"{v} ({label})" if label is not None else v
    cp_state = "verified" if cp["verified"] else ("failed" if cp["provided"] else "not_provided")
    tail_disp = cp["unanchored_tail_len"] if cp["unanchored_tail_len"] is not None else "n/a"
    proto_s = str(pol_assump.get("protocol", "bernoulli_iid_v1"))

    def _build_lines(unit_lim: int, pop_lim: int, action_lim: int) -> list[str]:
        unit_s = _clip(str(pol_assump.get("sampling_unit", "n/a")), unit_lim)
        pop_s = _clip(str(pol_assump.get("population", "n/a")), pop_lim)
        claim_s = obs.get("claim_scope", "evaluable_responses_only")
        lines = [
            f"independence_boundary: outcomes alone cannot prove {proto_s} independence (unit={unit_s})",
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
        if exclusions:
            codes = ", ".join(
                f"{e['code']}@{e['sequence']}" if e["sequence"] is not None else e["code"]
                for e in exclusions[:5]
            )
            suffix = f" (+{len(exclusions) - 5} more)" if len(exclusions) > 5 else ""
            lines.append(f"incomparability_reasons: {codes}{suffix}")
            first = exclusions[0]
            lines.append(
                f"exclusion_next_action({first['category']}): {_clip(first['next_action'], action_lim)}"
            )
        return lines

    for unit_lim, pop_lim, action_lim in ((52, 64, 140), (32, 40, 100), (20, 24, 72)):
        rendered = "\n".join(_build_lines(unit_lim, pop_lim, action_lim)) + "\n"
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
    exclusions = summarize_exclusions(verdict_doc)

    label = _closure_label(v, st)
    title_suffix = f" ({label})" if label is not None else ""
    sampling_unit = pol_assump.get("sampling_unit", "n/a")
    population = pol_assump.get("population", "n/a")
    protocol = pol_assump.get("protocol", "bernoulli_iid_v1")
    out: list[str] = [
        f"> **Independence Assumption Boundary (read before verdict):** Binary outcomes alone cannot prove "
        f"`{protocol}` independence across trials. Validity depends on the pre-registered sampling unit "
        f"(`{sampling_unit}`), target population (`{population}`), authorized protocol attestation, and an "
        f"externally anchored checkpoint.",
        "",
        f"# Riskweir Evaluation Report — `{v}`{title_suffix}",
        "",
        f"- **Family:** `{verdict_doc['family_id']}` (registry: `{verdict_doc['family_registry_ref']}`)",
        f"- **Policy digest:** `{verdict_doc['policy_digest']}`",
        f"- **Rule:** `{r['rule_id']}` — $H_0: p_{{\\text{{failure}}}} \\ge {r['null_threshold']}$, $q = {r['alternative_q']}$, $\\alpha = {r['alpha']}$, threshold $1/\\alpha = {r['threshold_e']:.6g}$ ($\\log(1/\\alpha) = {r['log_threshold']:.6f}$)",
        f"- **Sampling unit:** {sampling_unit}",
        f"- **Target population:** {population}",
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

    if exclusions:
        out.extend(
            [
                "## Excluded Session Diagnostics & Next Actions",
                "",
                "| Session / Seq | Code | Category | Reason | Next Action |",
                "|---|---|---|---|---|",
            ]
        )
        for ex in exclusions:
            seq_tag = f"`{ex['family_id']}` (seq {ex['sequence']})" if ex["sequence"] is not None else f"`{ex['family_id']}` (family)"
            out.append(
                f"| {seq_tag} | `{ex['code']}` | `{ex['category']}` | {ex['reason']}: {ex['message']} | {ex['next_action']} |"
            )
        out.append("")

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
