"""SSVC vectors shared with the frontend mirror (frontend/src/lib/ssvc-rules.ts).

On a shared link the frontend recomputes the verdict from the fields the link
carries, so its copy of the rules has to decide the way this package does.
tests/fixtures/ssvc_vectors.json is run here against the real functions and by
frontend/scripts/ssvc-rules.test.mjs against the mirror.
"""

import itertools
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from sec_recon_agent.agent.schema import CVEReference, Severity, SsvcBasis
from sec_recon_agent.agent.ssvc import (
    SsvcSignals,
    assess_from_signals,
    assess_ssvc,
    band_for_score,
    decide_for_signals,
)
from sec_recon_agent.agent.trajectory import ToolInvocation

VECTORS = json.loads((Path(__file__).parents[1] / "fixtures/ssvc_vectors.json").read_text())


def test_no_section_of_the_vectors_is_empty() -> None:
    """A parametrized test over an empty list collects nothing and passes."""
    for section in ("bands", "decide", "reduce", "runs"):
        assert VECTORS[section], section


def _names(section: str) -> list[str]:
    return [vector["name"] for vector in VECTORS[section]]


def _signals(raw: dict[str, Any]) -> SsvcSignals:
    severity = raw["severity"]
    return SsvcSignals(**{**raw, "severity": Severity(severity) if severity else None})


@pytest.mark.parametrize(("score", "band"), VECTORS["bands"])
def test_band(score: float, band: str) -> None:
    assert band_for_score(score).value == band


@pytest.mark.parametrize("vector", VECTORS["decide"], ids=_names("decide"))
def test_decide(vector: dict[str, Any]) -> None:
    decision, rule = decide_for_signals(_signals(vector["signals"]))
    assert (decision.value, rule) == (vector["decision"], vector["rule"])


def test_the_vectors_reach_every_rule_the_ladder_returns() -> None:
    """A rule added to the ladder needs a vector, and so reaches the mirror.

    The grid covers the six inputs the ladder reads today, EPSS in steps of
    0.05 plus the values around each cut.
    """
    epss = [None, *(step / 20 for step in range(21)), 0.09, 0.49, 0.94]
    grid = itertools.product(
        (False, True), (None, False, True), (False, True), epss, epss, (None, *Severity)
    )
    reachable = {decide_for_signals(SsvcSignals(*combo))[1] for combo in grid}
    assert {vector["rule"] for vector in VECTORS["decide"]} == reachable


@pytest.mark.parametrize("vector", VECTORS["reduce"], ids=_names("reduce"))
def test_reduce(vector: dict[str, Any]) -> None:
    assessment = assess_from_signals(
        ((cve_id, _signals(raw)) for cve_id, raw in vector["items"]),
        basis=SsvcBasis.REPORT,
    )
    assert (assessment.decision.value, assessment.rule, assessment.driving_cve) == (
        vector["decision"],
        vector["rule"],
        vector["driving_cve"],
    )


def _returns(cve: dict[str, Any], silent: Sequence[str]) -> list[ToolInvocation]:
    """The tool returns of a run whose report copied them faithfully.

    `silent` names the feeds that never answered for this CVE, by the name
    `unverified_signals` gives them.
    """
    cve_id = cve["cve_id"]
    exploit = cve["exploits_public"]
    scored = cve["epss_probability"] is not None
    returns: dict[str, tuple[str, dict[str, Any]]] = {
        "kev": (
            "kev_check",
            {
                "in_catalog": cve["in_kev_catalog"],
                "known_ransomware_use": cve["known_ransomware_use"],
            },
        ),
        "exploit": (
            "exploit_check",
            {
                "has_public_exploit": exploit,
                "exploit_db": "found" if exploit else "not_found",
                "github": "skipped",
            },
        ),
        "epss": (
            "epss_score",
            {
                "status": "found" if scored else "not_found",
                "probability": cve["epss_probability"],
                "percentile": cve["epss_percentile"],
            },
        ),
        "severity": (
            "cve_lookup",
            {
                "description": "A flaw.",
                "cvss_v3_score": cve["cvss_v3_score"],
                "published": "2024-01-01",
                "last_modified": "2024-01-02",
            },
        ),
    }
    return [
        ToolInvocation(
            tool_name=tool,
            tool_call_id=f"{tool}-{cve_id}",
            args={"cve_id": cve_id},
            content={"cve_id": cve_id, **content},
            outcome="success",
        )
        for feed, (tool, content) in returns.items()
        if feed not in silent
    ]


@pytest.mark.parametrize("vector", VECTORS["runs"], ids=_names("runs"))
def test_run(vector: dict[str, Any]) -> None:
    """The verdict a server stamps on a report whose fields match its tools.

    The frontend test asserts the other half: a link carrying these fields and
    this verdict reads as `vector["link"]`.
    """
    cves = [
        CVEReference(
            summary="A flaw.", nvd_url=f"https://nvd.nist.gov/vuln/detail/{cve['cve_id']}", **cve
        )
        for cve in vector["cves"]
    ]
    invocations = None
    if vector.get("trajectory", True):
        silent = vector.get("silent", {})
        invocations = [
            invocation
            for cve in [*vector["cves"], *vector.get("omitted", [])]
            for invocation in _returns(cve, silent.get(cve["cve_id"], ()))
        ]
    assessment = assess_ssvc(cves, invocations)
    assert assessment.model_dump(mode="json", exclude={"rationale"}) == vector["ssvc"]
