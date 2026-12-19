"""Edition detection, mechanical tier gating (RW-E004), and doctor probes for Riskweir.

Free builds omit proprietary packages and enforce edition boundaries fail-closed.
`RISKWEIR_EDITION=free|pro|enterprise` may only restrict installed capabilities, never elevate them.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import sys

EDITIONS = ("free", "pro", "enterprise")
EXIT_EDITION_DENIED = 2

_CAPABILITIES: tuple[tuple[str, ...], ...] = (
    (
        "evaluate",
        "validate-policy",
        "estimate",
        "ingest",
        "checkpoint",
        "record-event",
        "verify",
        "export-evidence",
        "verify-evidence",
        "doctor",
    ),
    (
        "batch",
        "power-plan",
        "quorum",
        "paired",
    ),
    (
        "export-evidence-signed",
        "verify-evidence-signed",
        "sign-policy",
        "head-cas",
    ),
)


class EditionError(RuntimeError):
    """Raised when a command requires a higher Riskweir edition than currently active."""

    def __init__(self, feature: str, tier: str, active: str) -> None:
        super().__init__(
            f"RW-E004: '{feature}' requires Riskweir {tier.title()} (active edition: {active}). "
            "See EDITIONS.md for commercial licensing or the complimentary Open-Source Maintainer Grant."
        )
        self.feature = feature
        self.tier = tier
        self.active = active


def _plugin_name(tier: str) -> str:
    if tier not in EDITIONS[1:]:
        raise ValueError(f"unknown plugin edition: {tier!r}")
    name = f"riskweir_{tier}"
    root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    if os.path.isfile(os.path.join(root, name, "__init__.py")) and root not in sys.path:
        sys.path.insert(0, root)
    return name


def active_edition() -> str:
    """Return active edition ('free', 'pro', or 'enterprise') bounded by installed plugins and RISKWEIR_EDITION."""
    requested = os.environ.get("RISKWEIR_EDITION")
    ceiling = len(EDITIONS) - 1 if requested is None else (
        EDITIONS.index(requested) if requested in EDITIONS else 0
    )
    available = 0
    for level in range(1, ceiling + 1):
        spec = importlib.util.find_spec(_plugin_name(EDITIONS[level]))
        if spec is None or spec.loader is None or spec.submodule_search_locations is None:
            break
        available = level
    return EDITIONS[available]


def edition_capabilities(edition: str) -> list[str]:
    idx = EDITIONS.index(edition)
    return [feature for group in _CAPABILITIES[: idx + 1] for feature in group]


def require_edition(feature: str, tier: str) -> None:
    active = active_edition()
    if EDITIONS.index(active) < EDITIONS.index(tier):
        raise EditionError(feature, tier, active)


def edition_plugin(tier: str, feature: str):
    require_edition(feature, tier)
    return importlib.import_module(_plugin_name(tier))


def read_version() -> str:
    root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    version_file = os.path.join(root, "VERSION")
    if os.path.isfile(version_file):
        with open(version_file, encoding="utf-8") as file:
            return file.read().strip()
    return "0.3.0"


def doctor_report() -> dict[str, object]:
    import platform
    import shutil

    edition = active_edition()
    requested = os.environ.get("RISKWEIR_EDITION")
    return {
        "schema_version": "riskweir.doctor/1",
        "version": read_version(),
        "edition": edition,
        "requested_edition_env": requested,
        "capabilities": edition_capabilities(edition),
        "python": {
            "version": platform.python_version(),
            "implementation": sys.implementation.name,
            "executable": sys.executable,
            "supported": sys.version_info >= (3, 11),
        },
        "tools": {
            "ssh_keygen": shutil.which("ssh-keygen"),
        },
        "standalone": {
            "requires_drift": False,
            "runtime_dependencies": [],
            "action_authority": "none",
            "owner_decision": None,
        },
    }
