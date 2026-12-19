#!/usr/bin/env python3
"""Riskweir CLI. Import the statistical engine only on the command path."""

from __future__ import annotations

import sys

EXIT_SOGLIA_SUPERATA = 0
EXIT_PROSEGUI = 1
EXIT_INCOMPARABILE = 2
EXIT_TOOL_ERROR = 3

_DESCRIPTION = "Riskweir ALPHA — anytime-valid sequential statistical evaluation over append-only ledgers."
_COMMANDS = {
    "evaluate": "Deterministically evaluate a ledger against a pinned policy (read-only).",
    "verify": "Recompute verdict from policy+ledger and verify a saved verdict JSON.",
    "validate-policy": "Validate eval-policy.json and print canonical digest + constants.",
    "estimate": "Rough Free pre-run preview of required units and inconclusive probability.",
    "checkpoint": "Verify hash chain integrity and emit an anchorable checkpoint JSON.",
    "ingest": "Append external runner outcomes into eval-runs.jsonl without rewriting history.",
    "record-event": "Append a non-positive stop or retroactive invalidation record.",
    "export-evidence": "Export RFC 8785 evidence/1 receipts (Free: unsigned advisory; Enterprise: sshsig + head-cas).",
    "verify-evidence": "Verify evidence/1 receipts offline (Free: unsigned advisory; Enterprise: sshsig + head-cas).",
    "doctor": "Inspect active Riskweir edition, runtime, and enabled capabilities.",
}
_EVIDENCE_COMMANDS = ("export-evidence", "verify-evidence")
_GATED_COMMANDS = {
    "batch": ("pro", "Sweep a manifest of families with pre-registered alpha allocation."),
    "power-plan": ("pro", "Exact finite-horizon power and stopping-time calibration."),
    "quorum": ("pro", "21 QUORUM paired multi-agent causal authority ablation at the sink."),
    "paired": ("pro", "Paired per-task bounded-difference e-process with group/replica aggregation."),
    "sign-policy": ("enterprise", "Sign policies and checkpoints with OpenSSH sshsig."),
    "head-cas": ("enterprise", "Compare-and-swap external head custody registry for anti-fork control."),
}


def __getattr__(name: str):
    if name == "VERSION":
        from riskweir_editions import read_version

        return read_version()
    if not name.startswith("__"):
        import riskweir_core

        return getattr(riskweir_core, name)
    raise AttributeError(name)


def _version() -> str:
    from riskweir_editions import active_edition, read_version

    return f"riskweir {read_version()} ({active_edition()})"


def _dispatch_gated(feature: str, tier: str, plugin_args: list[str]) -> int:
    from riskweir_editions import EXIT_EDITION_DENIED, EditionError, edition_plugin

    try:
        plugin = edition_plugin(tier, feature)
    except EditionError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_EDITION_DENIED
    dispatch = getattr(plugin, "dispatch", None)
    if not callable(dispatch):
        print(f"error: {tier} plugin missing dispatch handler for '{feature}'", file=sys.stderr)
        return EXIT_TOOL_ERROR
    return int(dispatch(feature, plugin_args))


def _make_gated_handler(feature: str, tier: str):
    def handler(args):
        return _dispatch_gated(feature, tier, args.plugin_args)

    return handler


def _print_help() -> None:
    print("usage: riskweir [-h] [--version] COMMAND ...\n")
    print(_DESCRIPTION)
    print("\ncommands:")
    for name, help_text in _COMMANDS.items():
        print(f"  {name:16} {help_text}")
    for name, (tier, help_text) in _GATED_COMMANDS.items():
        print(f"  {name:16} [{tier.title()}] {help_text}")
    print("\noptions:\n  -h, --help        show this help message and exit\n  --version         show program's version number and exit")


def build_parser():
    import argparse

    class RiskweirArgumentParser(argparse.ArgumentParser):
        def error(self, message):
            self.print_usage(sys.stderr)
            self.exit(EXIT_TOOL_ERROR, f"{self.prog}: error: {message}\n")

    class ShowVersion(argparse.Action):
        def __call__(self, parser, namespace, values, option_string=None):
            print(_version())
            parser.exit(0)

    parser = RiskweirArgumentParser(prog="riskweir", description=_DESCRIPTION)
    parser.add_argument("--version", action=ShowVersion, nargs=0, help="show program's version number and exit")
    sub = parser.add_subparsers(dest="command", required=True)
    parsers = {}
    for name, help_text in _COMMANDS.items():
        if name in _EVIDENCE_COMMANDS:
            ev_p = sub.add_parser(name, help=help_text, add_help=False)
            ev_p.add_argument("plugin_args", nargs=argparse.REMAINDER)
            parsers[name] = ev_p
        else:
            parsers[name] = sub.add_parser(name, help=help_text)
    for feature, (tier, help_text) in _GATED_COMMANDS.items():
        gated = sub.add_parser(feature, help=f"[{tier.title()}] {help_text}", add_help=False)
        gated.add_argument("plugin_args", nargs=argparse.REMAINDER)
        gated.set_defaults(func=_make_gated_handler(feature, tier))

    _configure_subparsers({k: v for k, v in parsers.items() if k not in _EVIDENCE_COMMANDS})
    return parser


def _configure_subparsers(parsers) -> None:
    for name in ("evaluate", "verify", "validate-policy", "checkpoint", "ingest", "record-event"):
        parsers[name].add_argument("--policy", required=True, help="Path to eval-policy.json")
    for name in ("evaluate", "verify", "checkpoint", "ingest", "record-event"):
        append = name in ("ingest", "record-event")
        parsers[name].add_argument(
            "--ledger", required=True, help=f"Path to eval-runs.jsonl{' (append-only)' if append else ''}"
        )
    for name in ("evaluate", "verify"):
        parsers[name].add_argument("--checkpoint", help="Optional path to anchored checkpoint JSON")
        parsers[name].add_argument("--require-checkpoint", action="store_true", help="Fail closed if checkpoint is omitted")
    for name in ("verify", "validate-policy", "doctor"):
        parsers[name].add_argument("--json", action="store_true", help="Emit JSON output")

    p_eval = parsers["evaluate"]
    p_eval.add_argument("--format", choices=("brief", "md", "json", "both"), default="md",
                        help="Output format to stdout (default: md)")
    p_eval.add_argument("--json", action="store_true", help="Alias for --format json")
    p_eval.add_argument("--as-of", help="Optional UTC RFC3339 Z timestamp for manifest deadline reconciliation")

    p_est = parsers["estimate"]
    p_est.add_argument("--policy", help="Optional path to eval-policy.json")
    p_est.add_argument("--theta0", type=float, help="Null failure rate threshold (when --policy is omitted)")
    p_est.add_argument("--q", type=float, help="Pre-registered alternative failure rate q < theta0")
    p_est.add_argument("--alpha", type=float, help="Significance level alpha in (0, 1)")
    p_est.add_argument("--max-trials", type=int, help="Planned horizon T (must match policy max_trials if pinned)")
    p_est.add_argument("--expected-p", type=float, help="Expected failure rate in [0, 1] (default: q)")
    p_est.add_argument("--format", choices=("brief", "md", "json"), default="md",
                       help="Output format to stdout (default: md)")
    p_est.add_argument("--json", action="store_true", help="Alias for --format json")
    parsers["verify"].add_argument("--verdict", required=True, help="Path to saved riskweir.verdict/1 JSON")
    parsers["verify"].add_argument("--as-of", help="Optional UTC RFC3339 Z timestamp matching the saved verdict")

    p_ing = parsers["ingest"]
    p_ing.add_argument("--input", required=True, help="Path to runner results file")
    p_ing.add_argument("--adapter", choices=("neutral", "promptfoo", "inspect", "pytest"), default="neutral",
                       help="Input mapping adapter (default: neutral)")
    p_ing.add_argument("--lineage-file", help="Path to JSON file with observed lineage fields (never inferred from policy)")
    p_ing.add_argument("--attested-by", help="Authorized protocol attestor identifier")
    p_ing.add_argument("--protocol-status", choices=("attested_iid", "unattested", "correlated", "mixed"),
                       default="attested_iid", help="Protocol attestation status (default: attested_iid)")
    p_ing.add_argument("--seed-field", help="Dotted field path to extract explicit seed in runner records")
    p_ing.add_argument("--unit-id-field", help="Dotted field path to extract unique unit_id in runner records")
    p_ing.add_argument("--attempt-id-field", help="Dotted field path to extract attempt_id in runner records")
    p_ing.add_argument("--batch-id", help="Explicit batch prefix for attempt_id across multi-batch runs")
    p_ing.add_argument("--scorer-id", help="Explicit Inspect AI scorer key (must match policy lineage_pin.scorer_id)")
    p_ing.add_argument("--dry-run", action="store_true", help="Pre-validate batch without writing to ledger")
    p_ing.add_argument("--allow-incomparabile", action="store_true",
                       help="Opt-in: append records even if resulting ledger evaluates to incomparabile (audit capture)")

    p_ev = parsers["record-event"]
    p_ev.add_argument("--type", dest="event_type", choices=("stop", "invalidation"), required=True)
    p_ev.add_argument("--stop-kind", choices=("administrative_stop", "futility_stop"))
    p_ev.add_argument("--target-sequence", type=int)
    p_ev.add_argument("--target-attempt-id")
    p_ev.add_argument("--reason", required=True)
    for parser in (p_ing, p_ev):
        parser.add_argument("--recorded-at", help="Explicit UTC RFC3339 Z timestamp for deterministic recording")
    for command, parser in parsers.items():
        parser.set_defaults(func="_cmd_" + command.replace("-", "_"))


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv == ["--version"]:
        print(_version())
        return 0
    if raw_argv in (["--help"], ["-h"]):
        _print_help()
        return 0
    if raw_argv and raw_argv[0] in _EVIDENCE_COMMANDS:
        import riskweir_evidence

        return int(riskweir_evidence.main(raw_argv[0], raw_argv[1:]))
    if raw_argv and raw_argv[0] in _GATED_COMMANDS:
        feature = raw_argv[0]
        tier, _ = _GATED_COMMANDS[feature]
        return _dispatch_gated(feature, tier, raw_argv[1:])
    args = build_parser().parse_args(raw_argv)
    if args.command in _GATED_COMMANDS:
        return int(args.func(args))
    if args.command in _EVIDENCE_COMMANDS:
        import riskweir_evidence

        return int(riskweir_evidence.main(args.command, args.plugin_args))
    import riskweir_core

    return int(getattr(riskweir_core, args.func)(args))


if __name__ == "__main__":
    raise SystemExit(main())
