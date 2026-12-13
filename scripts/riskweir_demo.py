#!/usr/bin/env python3
"""Show the cost of alpha refinancing and replay the real standalone fixtures."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys

from riskweir import main as riskweir_main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "standalone-alpha"


def evaluate(fixture: str, expected_exit: int, expected_verdict: str, *, checkpoint: bool = True) -> dict:
    cmd = [
        "evaluate", "--policy", str(EXAMPLES / "eval-policy.json"),
        "--ledger", str(EXAMPLES / f"runs-{fixture}.jsonl"), "--json",
    ]
    if checkpoint:
        cmd += ["--checkpoint", str(EXAMPLES / f"checkpoint-{fixture}.json"), "--require-checkpoint"]
    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
        exit_code = riskweir_main(cmd)
    if exit_code != expected_exit:
        raise ValueError(f"{fixture}: exit {exit_code}, expected {expected_exit}: {stderr.getvalue()}")
    verdict = json.loads(stdout.getvalue())
    if (verdict["verdict"] != expected_verdict or verdict["owner_decision"] is not None
            or verdict["action_authority"] != "none"):
        raise ValueError(f"{fixture}: unexpected verdict or authority")
    if checkpoint and verdict["checkpoint"]["verified"] is not True:
        raise ValueError(f"{fixture}: checkpoint not verified")
    return verdict


def main() -> int:
    alpha = p = 0.05
    single = (1 - p) ** 60  # At n=60, only zero failures rejects the binomial null.
    refinanced = 1 - (1 - single) ** 20
    print(f"Fixed-n 0/100: UCB {1 - alpha ** (1 / 100):.2%}, valido solo a n prefissato.")
    print(f"20 rerun indipendenti × 60 trial sotto H0: {refinanced:.2%} di falsi superamenti "
          f"(esatto; un rerun {single:.2%}, budget α={alpha:.0%}).")
    try:
        positive = evaluate("soglia-superata", 0, "soglia_superata")
        stat = positive["statistics"]
        step, e, threshold = stat["first_crossing_step"], stat["e_at_crossing"], stat["threshold_e"]
        if step != 73 or f"{e:.2f}" != "20.30" or not e >= threshold == 20:
            raise ValueError("crossing fixture changed")
        print(f"0  {positive['verdict']:17} passo {step}: E_t={e:.2f} >= {threshold:g}")

        pending = evaluate("prosegui", 1, "prosegui")
        stat = pending["statistics"]
        if stat["admissible_trials"] != 40 or stat["crossed"] or not pending["stopping"]["can_continue"]:
            raise ValueError("pending fixture changed")
        print(f"1  {pending['verdict']:17} passo {stat['admissible_trials']}: "
              f"E_t={stat['e_value']:.2f} < {stat['threshold_e']:g}")

        rejected = evaluate("incomparabile-prompt-drift", 2, "incomparabile", checkpoint=False)
        diagnostic = "lineage_mismatch:prompt_digest@60"
        codes = {f"{item['code']}@{item['sequence']}" for item in rejected["diagnostics"]}
        if rejected["statistics"] is not None or diagnostic not in codes:
            raise ValueError("prompt drift fixture changed")
        print(f"2  {rejected['verdict']:17} {diagnostic}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"demo: {exc}", file=sys.stderr)
        return 1
    print('owner_decision: null · action_authority: "none"')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
