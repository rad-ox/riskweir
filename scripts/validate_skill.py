#!/usr/bin/env python3
"""Validate Riskweir SKILL.md frontmatter, local links, and routing invariants."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

REQUIRED_HEADINGS = (
    "## Authority & Inference Barriers",
    "## Turn-Minimized Workflow",
    "## Conditional Reference Loading",
    "## Gotchas & Output Contract",
)

REQUIRED_TOKENS = (
    "soglia_superata",
    "prosegui",
    "incomparabile",
    "owner_decision: null",
    'action_authority: "none"',
    "DRIFT",
    "Countergreen",
    "Assertide",
    "Keelpin",
    "Tarebeam",
    "21 · QUORUM",
)


def validate_skill(skill_dir: Path) -> dict[str, object]:
    errors: list[str] = []
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        return {"valid": False, "errors": [f"missing {skill_md}"]}

    text = skill_md.read_text(encoding="utf-8")
    if len(text) > 5_600:
        errors.append("SKILL.md exceeds the 5,600 character budget")
    fm_match = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not fm_match:
        errors.append("SKILL.md missing YAML frontmatter delimited by ---")
    else:
        fm = fm_match.group(1)
        if not re.search(r"^name:\s*riskweir\s*$", fm, re.M):
            errors.append("frontmatter missing 'name: riskweir'")
        if not re.search(r"^description:", fm, re.M):
            errors.append("frontmatter missing 'description'")

    for heading in REQUIRED_HEADINGS:
        if heading not in text:
            errors.append(f"missing required section heading: {heading}")

    for token in REQUIRED_TOKENS:
        if token not in text:
            errors.append(f"missing required routing/contract token: {token}")

    # Verify every local Markdown link resolves inside skill_dir
    for label, target in re.findall(r"\[([^\]]+)\]\(([^)]+)\)", text):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean = target.split("#", 1)[0]
        resolved = (skill_dir / clean).resolve()
        if not resolved.exists():
            errors.append(f"broken relative link [{label}]({target})")

    return {
        "valid": len(errors) == 0,
        "skill_dir": str(skill_dir),
        "bytes": len(text.encode("utf-8")),
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Riskweir SKILL.md package.")
    parser.add_argument("--skill-dir", default=".", help="Path to skill root directory")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    result = validate_skill(Path(args.skill_dir).resolve())
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        status = "PASS" if result["valid"] else "FAIL"
        print(f"skill-check: {status} ({result.get('bytes', 0)} bytes)")
        for err in result["errors"]:  # type: ignore[union-attr]
            print(f"  - {err}", file=sys.stderr)
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
