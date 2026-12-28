"""Deterministic, no-LLM SBOM gate.

Chains the existing tool logic in-process (sbom_ingest -> osv_lookup ->
KEV/EPSS/exploit enrichment -> SSVC) into a CI-consumable verdict. No model
call anywhere on this path: the gate is reproducible, free, and safe to run
on every pull request.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sec_recon_agent.gate.models import (
        FeedCoverage,
        FindingCoverage,
        GateFinding,
        GatePolicy,
        GateReport,
        SkippedComponent,
        SkipReason,
    )
    from sec_recon_agent.gate.runner import OsvRefusedEveryLookupError, run_gate

__all__ = [
    "FeedCoverage",
    "FindingCoverage",
    "GateFinding",
    "GatePolicy",
    "GateReport",
    "OsvRefusedEveryLookupError",
    "SkipReason",
    "SkippedComponent",
    "run_gate",
]

_FROM_RUNNER = frozenset({"OsvRefusedEveryLookupError", "run_gate"})


def __getattr__(name: str) -> Any:
    # Exports resolve on first access, not at package import. The console
    # script imports this package on its way to gate/cli.py; importing the
    # runner here would put the whole tool chain, and any dependency that
    # fails to import, ahead of the CLI's catch-all (exit 1 with a
    # traceback instead of exit 2).
    if name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    submodule = "runner" if name in _FROM_RUNNER else "models"
    return getattr(import_module(f"{__name__}.{submodule}"), name)
