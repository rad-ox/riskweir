"""Offline evidence/1 (riskweir.sequential@1) export and verification (Free unsigned advisory core).

Free supports local unsigned advisory receipts (custody: "none", advisory: true) with full
structured R1 claim-scope and missingness-sensitivity metadata, verifiable offline.
OpenSSH sshsig signing and head-cas custody metadata remain Enterprise-only (RW-E004).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

from eprocess import canonical_json_bytes
from riskweir_core import evaluate_ledger, validate_checkpoint_dict, validate_policy_dict
from riskweir_editions import EXIT_EDITION_DENIED, EditionError, active_edition, edition_plugin, require_edition

SCHEMA = "evidence/1"
PROFILE = "riskweir.sequential@1"
_SHA = re.compile(r"sha256:[0-9a-f]{64}")
_VERDICTS = {"soglia_superata", "prosegui", "incomparabile"}
_POPULATIONS = {"all_attempted_units", "evaluable_responses_only"}
_CUSTODY_MODES = {"none", "sshsig", "head-cas"}
_BODY_KEYS = set(
    "schema profile issuer subject context observed_at valid_until "
    "origins deps native result assumptions limitations".split()
)
_VERDICT_REQUIRED_KEYS = set(
    "schema_version verdict owner_decision action_authority disposition family_id family_registry_ref "
    "policy_digest rule ledger checkpoint statistics stopping diagnostics assumptions limitations".split()
)
_VERDICT_ALLOWED_KEYS = _VERDICT_REQUIRED_KEYS | {"observation", "sensitivity", "assignment"}


class EvidenceParser(argparse.ArgumentParser):
    def __init__(self, feature: str, **kwargs: Any) -> None:
        super().__init__(prog=f"riskweir {feature}", allow_abbrev=False, **kwargs)

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def _number(value: int | float) -> str:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JCS requires finite binary64 numbers")
    if not number:
        return "0"
    mantissa, _, exponent = repr(abs(number)).partition("e")
    whole, _, frac = mantissa.partition(".")
    raw = whole + frac
    digits = raw.lstrip("0")
    point = len(whole) + int(exponent or "0") - (len(raw) - len(digits))
    digits = digits.rstrip("0")
    if point > 21 or point <= -6:
        tail = f".{digits[1:]}" if len(digits) > 1 else ""
        rendered = f"{digits[0]}{tail}e{point - 1:+d}"
    elif point <= 0:
        rendered = "0." + "0" * -point + digits
    elif point >= len(digits):
        rendered = digits + "0" * (point - len(digits))
    else:
        rendered = digits[:point] + "." + digits[point:]
    return ("-" if number < 0 else "") + rendered


def jcs_bytes(value: Any) -> bytes:
    """RFC 8785 JSON Canonicalization Scheme (I-JSON, binary64, UTF-16 key order)."""

    def encode(item: Any) -> str:
        if item is None:
            return "null"
        if type(item) is bool:
            return "true" if item else "false"
        if type(item) in (float, int):
            return _number(item)
        if isinstance(item, str):
            return json.dumps(item, ensure_ascii=False)
        if isinstance(item, list):
            return "[" + ",".join(map(encode, item)) + "]"
        if isinstance(item, dict):
            keys = sorted(item, key=lambda key: key.encode("utf-16-be"))
            return "{" + ",".join(f"{encode(key)}:{encode(item[key])}" for key in keys) + "}"
        raise ValueError(f"not a JSON value: {type(item).__name__}")

    return encode(value).encode("utf-8")


def read_json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key!r}")
            result[key] = value
        return result

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    jcs_bytes(value)
    return value


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def write_output(data: bytes, path: Path | None) -> None:
    if path is None:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _record(value: Any, keys: Any) -> bool:
    return isinstance(value, dict) and value.keys() == set(keys)


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _utc(value: Any) -> None:
    _require(
        isinstance(value, str) and bool(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value)),
        "expected UTC timestamp YYYY-MM-DDTHH:MM:SSZ",
    )
    datetime.fromisoformat(value[:-3] + "59Z" if value.endswith("60Z") else value)


def _extract_scope_projection(
    saved: dict[str, Any],
    policy: dict[str, Any],
    verdict: str,
    head_anchored: bool,
) -> dict[str, Any]:
    obs = saved.get("observation")
    pol_obs = policy.get("observation_policy")
    pol_declared = (
        str(pol_obs["claim_scope"])
        if isinstance(pol_obs, dict) and pol_obs.get("claim_scope") in _POPULATIONS
        else "evaluable_responses_only"
    )
    if isinstance(obs, dict) and obs.get("claim_scope") in _POPULATIONS:
        declared_population = str(obs["claim_scope"])
        _require(
            declared_population == pol_declared,
            "native verdict observation.claim_scope does not match policy observation_policy.claim_scope",
        )
    else:
        declared_population = pol_declared

    sens = saved.get("sensitivity")
    if verdict == "incomparabile":
        missingness_sensitivity: dict[str, Any] | None = None
        effective_population: str | None = None
    elif isinstance(sens, dict):
        missingness_sensitivity = {
            "method": str(sens["method"]),
            "unobservable_trials": int(sens["unobservable_trials"]),
            "primary_verdict_m_null": str(sens["primary_verdict_m_null"]),
            "prudent_verdict_m_fail": str(sens["prudent_verdict_m_fail"]),
            "verdict_changed": bool(sens["verdict_changed"]),
            "claim_limited": bool(sens["claim_limited"]),
            "declared_claim_scope": str(sens["declared_claim_scope"]),
            "effective_claim_scope": str(sens["effective_claim_scope"]),
        }
        effective_population = str(sens["effective_claim_scope"])
    else:
        missingness_sensitivity = None
        effective_population = declared_population

    asgn = saved.get("assignment")
    if verdict == "incomparabile":
        prefix_complete = False
    elif isinstance(asgn, dict):
        prefix_complete = (
            int(asgn.get("queued_out_of_order_trials", 0)) == 0
            and len(asgn.get("expired_missing_units") or []) == 0
        )
    else:
        prefix_complete = True

    restriction_reasons: list[str] = []
    if verdict == "incomparabile":
        restriction_reasons.append("verdict_incomparabile")
    if missingness_sensitivity is not None and missingness_sensitivity["verdict_changed"]:
        restriction_reasons.append("missingness_sensitivity_verdict_flip")
    if (
        verdict != "incomparabile"
        and declared_population == "all_attempted_units"
        and effective_population != "all_attempted_units"
    ):
        restriction_reasons.append("claim_scope_limited_by_missingness")
    if verdict != "incomparabile" and not prefix_complete:
        restriction_reasons.append("assignment_prefix_incomplete")
    if not head_anchored:
        restriction_reasons.append("ledger_head_not_anchored")

    claim_restricted = bool(restriction_reasons)
    scope_blocks_support = declared_population == "all_attempted_units" and (
        effective_population != "all_attempted_units" or not prefix_complete
    )
    return {
        "declared_population": declared_population,
        "effective_population": effective_population,
        "claim_restricted": claim_restricted,
        "restriction_reasons": restriction_reasons,
        "missingness_sensitivity": missingness_sensitivity,
        "prefix_complete": prefix_complete,
        "scope_blocks_support": scope_blocks_support,
    }


def project_native(
    artifacts: dict[str, bytes],
    *,
    custody_mode: str = "none",
    custody_context: dict[str, Any] | None = None,
    extra_limitations: list[str] | None = None,
) -> dict[str, Any]:
    _require(custody_mode in _CUSTODY_MODES, f"unsupported custody mode: {custody_mode!r}")
    if custody_mode == "head-cas":
        _require(isinstance(custody_context, dict), "head-cas custody mode requires custody context")
    else:
        _require(custody_context is None, "custody context is only valid in head-cas mode")

    saved = read_json(artifacts["verdict"])
    policy, policy_digest, spec = validate_policy_dict(read_json(artifacts["policy"]))
    _require(
        isinstance(saved, dict)
        and _VERDICT_REQUIRED_KEYS <= saved.keys() <= _VERDICT_ALLOWED_KEYS
        and saved["schema_version"] == "riskweir.verdict/1"
        and isinstance(saved["verdict"], str)
        and saved["verdict"] in _VERDICTS
        and saved["owner_decision"] is None
        and saved["action_authority"] == "none"
        and saved["disposition"] == "ephemeral",
        "invalid native verdict",
    )
    _require(
        saved["family_id"] == policy["family_id"]
        and saved["policy_digest"] == policy_digest
        and saved["family_registry_ref"] == policy["family_registry_ref"],
        "native verdict does not match policy",
    )
    rule = {
        "rule_id": spec.rule_id,
        "null_threshold": spec.null_threshold,
        "alternative_q": spec.alternative_q,
        "alpha": spec.alpha,
        "threshold_e": spec.threshold_e,
        "log_threshold": spec.log_threshold,
    }
    _require(saved["rule"] == rule, "native rule does not match policy")
    ledger = saved["ledger"]
    _require(
        isinstance(ledger, dict)
        and type(ledger.get("admissible_trials")) is int
        and ledger["admissible_trials"] >= 0
        and type(ledger.get("chain_valid")) is bool
        and isinstance(ledger.get("head_hash"), str)
        and bool(_SHA.fullmatch(ledger["head_hash"])),
        "invalid native ledger summary",
    )
    checkpoint = saved["checkpoint"]
    stopping = saved["stopping"]
    _require(
        isinstance(checkpoint, dict)
        and type(checkpoint.get("provided")) is bool
        and "verified" in checkpoint
        and type(checkpoint["verified"]) in (bool, type(None))
        and isinstance(stopping, dict)
        and "first_crossing_step" in stopping,
        "invalid native checkpoint or stopping summary",
    )
    verdict = saved["verdict"]
    step = stopping["first_crossing_step"]
    _require(
        (
            verdict == "incomparabile"
            and saved["statistics"] is None
            or verdict != "incomparabile"
            and isinstance(saved["statistics"], dict)
        )
        and (
            type(step) is int and ledger["chain_valid"] and 0 < step <= ledger["admissible_trials"]
            if verdict == "soglia_superata"
            else step is None
        ),
        "invalid native statistical summary",
    )
    _require(
        isinstance(saved["limitations"], list) and all(map(_text, saved["limitations"])),
        "invalid native limitations",
    )

    cp = validate_checkpoint_dict(read_json(artifacts["checkpoint"])) if "checkpoint" in artifacts else None
    replayed = False
    if "ledger" in artifacts:
        if checkpoint["provided"] and cp is None:
            raise ValueError("provide the native checkpoint to replay the saved verdict")
        lines = artifacts["ledger"].decode("utf-8").splitlines()
        recomputed = evaluate_ledger(policy, policy_digest, spec, lines, checkpoint=cp)
        if cp is None and verdict == "incomparabile" and canonical_json_bytes(recomputed) != canonical_json_bytes(saved):
            recomputed = evaluate_ledger(policy, policy_digest, spec, lines, require_checkpoint=True)
        _require(
            canonical_json_bytes(recomputed) == canonical_json_bytes(saved),
            "native verdict differs from deterministic ledger replay",
        )
        replayed = True
    elif cp is not None:
        _require(
            checkpoint["provided"]
            and cp["family_id"] == policy["family_id"]
            and cp["policy_digest"] == policy_digest
            and cp["sequence"] == checkpoint.get("anchored_sequence")
            and cp["entry_hash"] == checkpoint.get("anchored_hash"),
            "native checkpoint does not match verdict",
        )

    anchored = replayed and cp is not None and checkpoint["verified"] is True
    head_anchored = anchored and cp["sequence"] == ledger.get("head_sequence") and cp["entry_hash"] == ledger["head_hash"]
    scope_info = _extract_scope_projection(saved, policy, verdict, head_anchored)
    support = verdict == "soglia_superata" and head_anchored and not scope_info["scope_blocks_support"]
    advisory = custody_mode == "none"

    context: dict[str, Any] = {
        "policy": policy_digest,
        "execution": digest(artifacts["ledger"]) if replayed else None,
        "custody": custody_context if custody_context is not None else "none",
    }

    limitations = [*saved["limitations"]]
    if advisory:
        limitations.append(
            "Unsigned local advisory evidence/1 receipt (custody: none); establishes deterministic artifact parity only, "
            "not issuer identity or anti-fork custody."
        )
    else:
        limitations.append("An SSH signature attests bytes, not the truth of sampling assumptions.")
    if not head_anchored:
        limitations.append("No replay with a verified ledger head anchor; no positive support.")
    if verdict == "soglia_superata" and head_anchored and scope_info["scope_blocks_support"]:
        limitations.append(
            "Declared claim scope 'all_attempted_units' is not supported because effective scope is restricted; "
            "positive_support is false."
        )
    if extra_limitations:
        limitations.extend(extra_limitations)

    return {
        "snapshot": ledger["head_hash"],
        "context": context,
        "native": [
            {
                "role": role,
                "media_type": "application/x-ndjson" if role == "ledger" else "application/json",
                "digest": digest(raw),
            }
            for role, raw in sorted(artifacts.items())
        ],
        "result": {
            "verdict": verdict,
            "positive_support": support,
            "family_id": policy["family_id"],
            "rule": rule,
            "admissible_trials": ledger["admissible_trials"],
            "first_crossing_step": step,
            "native_replayed": replayed,
            "checkpoint_verified": anchored,
            "ledger_head_anchored": head_anchored,
            "head_anchored": head_anchored,
            "declared_population": scope_info["declared_population"],
            "effective_population": scope_info["effective_population"],
            "claim_restricted": scope_info["claim_restricted"],
            "restriction_reasons": scope_info["restriction_reasons"],
            "missingness_sensitivity": scope_info["missingness_sensitivity"],
            "prefix_complete": scope_info["prefix_complete"],
            "custody": custody_mode,
            "advisory": advisory,
            "owner_decision": None,
            "action_authority": "none",
        },
        "assumptions": [
            "The policy and any checkpoint were protected and registered externally.",
            "The null and sampling assumptions apply to the admitted binary outcomes.",
        ],
        "limitations": limitations,
        "policy": policy,
        "policy_digest": policy_digest,
        "ledger": ledger,
        "checkpoint": cp,
        "head_anchored": head_anchored,
    }


def build_body(
    artifacts: dict[str, bytes],
    *,
    issuer: str,
    subject_id: str | None,
    observed_at: str,
    valid_until: str | None,
    domain: str,
    environment: str,
    origins: list[str],
    custody_mode: str = "none",
    custody_context: dict[str, Any] | None = None,
    extra_limitations: list[str] | None = None,
) -> dict[str, Any]:
    native = project_native(
        artifacts,
        custody_mode=custody_mode,
        custody_context=custody_context,
        extra_limitations=extra_limitations,
    )
    _require(all(map(_text, (issuer, subject_id, domain, environment))), "empty receipt identity or scope")
    _utc(observed_at)
    if valid_until is not None:
        _utc(valid_until)
        _require(valid_until > observed_at, "valid_until must be later than observed_at")
    _require(
        isinstance(origins, list) and all(map(_text, origins)) and len(origins) == len(set(origins)),
        "invalid or duplicate origins",
    )
    return {
        "schema": SCHEMA,
        "profile": PROFILE,
        "issuer": issuer,
        "subject": {
            "id": subject_id,
            "snapshot": native["snapshot"],
            "scope": {"domain": domain, "environment": environment, "quantifier": "statistical"},
        },
        "context": native["context"],
        "observed_at": observed_at,
        "valid_until": valid_until,
        "origins": sorted(origins),
        "deps": [],
        **{key: native[key] for key in ("native", "result", "assumptions", "limitations")},
    }


def compute_evidence_id(body: dict[str, Any]) -> str:
    return digest(b"evidence/1\x00" + jcs_bytes(body))


def read_artifacts(args: argparse.Namespace) -> dict[str, bytes]:
    artifacts = {"verdict": args.verdict.read_bytes(), "policy": args.policy.read_bytes()}
    for role in ("ledger", "checkpoint"):
        path = getattr(args, role)
        if path is not None:
            artifacts[role] = path.read_bytes()
    return artifacts


def verify_carrier_envelope(raw: bytes) -> tuple[dict[str, Any], str]:
    carrier = read_json(raw)
    _require(_record(carrier, ("id", "body")) and jcs_bytes(carrier) == raw, "invalid or noncanonical receipt carrier")
    body, identifier = carrier["body"], carrier["id"]
    _require(
        _record(body, _BODY_KEYS) and body["schema"] == SCHEMA and body["profile"] == PROFILE,
        "invalid evidence envelope or profile",
    )
    _require(identifier == compute_evidence_id(body), "evidence ID mismatch")
    subject = body["subject"]
    _require(
        _record(subject, ("id", "snapshot", "scope"))
        and _record(subject["scope"], ("domain", "environment", "quantifier")),
        "invalid evidence subject or scope",
    )
    return body, identifier


def _needs_enterprise(feature: str, argv: list[str]) -> bool:
    ent_flags = (
        ("--ssh-key", "--signature", "--signature-out", "--custody-record")
        if feature == "export-evidence"
        else ("--signature", "--allowed-signers", "--principal", "--custody-record")
    )
    for token in argv:
        if token == "--":
            break
        for flag in ent_flags:
            if token == flag or token.startswith(flag + "="):
                return True
    return False


def main(feature: str, argv: list[str]) -> int:
    exporting = feature == "export-evidence"
    ent_requested = _needs_enterprise(feature, argv)

    if ent_requested:
        ent_feature = f"{feature} (sshsig/custody)"
        try:
            plugin = edition_plugin("enterprise", ent_feature)
        except EditionError as exc:
            print(str(exc), file=sys.stderr)
            return EXIT_EDITION_DENIED
        return int(plugin.dispatch(feature, argv))

    if active_edition() == "enterprise" and ("-h" in argv or "--help" in argv):
        plugin = edition_plugin("enterprise", feature)
        return int(plugin.dispatch(feature, argv))

    parser = EvidenceParser(feature, description=__doc__)
    for field in ("verdict", "policy", "ledger", "checkpoint"):
        parser.add_argument(f"--{field}", type=Path, required=field in ("verdict", "policy"))
    if exporting:
        parser.add_argument("--out", type=Path)
        parser.add_argument("--issuer", default="riskweir")
        parser.add_argument("--subject-id")
        parser.add_argument("--observed-at")
        parser.add_argument("--valid-until")
        parser.add_argument("--domain", default="sequential-eval")
        parser.add_argument("--environment", default="unspecified")
        parser.add_argument("--origin", action="append", default=[])
    else:
        parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        artifacts = read_artifacts(args)
        if exporting:
            observed = (
                datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if args.observed_at is None
                else args.observed_at
            )
            native = read_json(artifacts["verdict"])
            body = build_body(
                artifacts,
                issuer=args.issuer,
                subject_id=(
                    args.subject_id
                    if args.subject_id is not None
                    else (native.get("family_id") if isinstance(native, dict) else None)
                ),
                observed_at=observed,
                valid_until=args.valid_until,
                origins=args.origin,
                domain=args.domain,
                environment=args.environment,
                custody_mode="none",
            )
            identifier = compute_evidence_id(body)
            write_output(jcs_bytes({"body": body, "id": identifier}), args.out)
        else:
            raw = args.receipt.read_bytes()
            body, identifier = verify_carrier_envelope(raw)
            receipt_custody = body["result"].get("custody") if isinstance(body.get("result"), dict) else None
            if receipt_custody == "head-cas":
                try:
                    require_edition("verify-evidence (head-cas custody)", "enterprise")
                except EditionError as exc:
                    print(str(exc), file=sys.stderr)
                    return EXIT_EDITION_DENIED
                raise ValueError("head-cas receipt requires --custody-record")
            if receipt_custody not in ("none", "sshsig"):
                raise ValueError(f"unsupported or missing receipt custody mode: {receipt_custody!r}")
            subject = body["subject"]
            expected = build_body(
                artifacts,
                issuer=body["issuer"],
                subject_id=subject["id"],
                observed_at=body["observed_at"],
                valid_until=body["valid_until"],
                origins=body["origins"],
                domain=subject["scope"]["domain"],
                environment=subject["scope"]["environment"],
                custody_mode=receipt_custody,
            )
            _require(jcs_bytes(expected) == jcs_bytes(body), "receipt does not match the native artifacts and profile")
            print(
                json.dumps(
                    {
                        "id": identifier,
                        "verified": True,
                        "signature_verified": None,
                        "advisory": body["result"]["advisory"],
                        "custody": body["result"]["custody"],
                        "result": body["result"],
                    },
                    sort_keys=True,
                )
            )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except (ValueError, ArithmeticError, RecursionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3 if exporting else 2
    return 0
