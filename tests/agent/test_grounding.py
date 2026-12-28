"""Tests for the pure grounding verifier.

All trajectories are synthetic ToolInvocation lists: no pydantic-ai imports.
Each claim-matrix row gets at least one test per direction (supported /
mismatch / unbacked), plus the policy edges: honest defaults produce no
claims, unparseable evidence degrades to unverifiable, fabricated CVE ids
short-circuit, and garbage input never raises.
"""

from typing import Any

import pytest

from sec_recon_agent.agent import grounding as grounding_module
from sec_recon_agent.agent.evidence import build_evidence
from sec_recon_agent.agent.grounding import (
    CVSS_SCORE_TOLERANCE,
    EPSS_TOLERANCE,
    MAX_FINDINGS,
    REPORT_CVE_CAP,
    verify_grounding,
)
from sec_recon_agent.agent.schema import (
    Confidence,
    CVEReference,
    GroundingClaimStatus,
    GroundingStatus,
    Severity,
    TriageReport,
)
from sec_recon_agent.agent.trajectory import ToolInvocation
from sec_recon_agent.mcp_server.effects import TOOL_EFFECTS
from sec_recon_agent.mcp_server.models import AttackTechnique

CVE = "CVE-2021-44228"


def _invocation(
    tool: str,
    content: object,
    args: dict[str, Any] | None = None,
    outcome: str = "success",
    call_id: str = "c1",
) -> ToolInvocation:
    return ToolInvocation(
        tool_name=tool,
        tool_call_id=call_id,
        args=args if args is not None else {"cve_id": CVE},
        content=content,
        outcome=outcome,  # type: ignore[arg-type]
    )


def _report(
    cve: CVEReference | None = None,
    techniques: list[AttackTechnique] | None = None,
) -> TriageReport:
    return TriageReport(
        summary="Test report.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        recommended_action="Patch.",
        cves=[cve] if cve is not None else [],
        attack_techniques=techniques or [],
    )


def _cve(**overrides: Any) -> CVEReference:
    base: dict[str, Any] = {
        "cve_id": CVE,
        "summary": "Log4Shell RCE.",
        "severity": Severity.CRITICAL,
        "exploits_public": False,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{CVE}",
    }
    base.update(overrides)
    return CVEReference(**base)


def _kev_content(**overrides: Any) -> dict[str, Any]:
    content: dict[str, Any] = {"cve_id": CVE, "in_catalog": True}
    content.update(overrides)
    return content


def _epss_content(**overrides: Any) -> dict[str, Any]:
    content: dict[str, Any] = {
        "cve_id": CVE,
        "status": "found",
        "probability": 0.97,
        "percentile": 0.99,
    }
    content.update(overrides)
    return content


def _cve_detail_content(score: float | None = 10.0) -> dict[str, Any]:
    return {
        "cve_id": CVE,
        "description": "Remote code execution in Log4j.",
        "cvss_v3_score": score,
        "published": "2021-12-10",
        "last_modified": "2021-12-15",
    }


def _exploit_content(has_exploit: bool = True, *, github: str = "skipped") -> dict[str, Any]:
    return {
        "cve_id": CVE,
        "has_public_exploit": has_exploit,
        "exploit_db": "found" if has_exploit else "not_found",
        "github": github,
    }


def _statuses(report: TriageReport, invocations: list[ToolInvocation]) -> dict[str, str]:
    """Map field -> status for the non-supported findings."""
    assessment = verify_grounding(report, invocations)
    return {f.field: f.status.value for f in assessment.findings}


# --- overall status ---------------------------------------------------------


def test_none_invocations_is_not_evaluated() -> None:
    assessment = verify_grounding(_report(), None)
    assert assessment.status is GroundingStatus.NOT_EVALUATED
    assert assessment.claims_checked == 0
    assert assessment.findings == []


def test_empty_report_over_empty_trajectory_is_vacuously_grounded() -> None:
    assessment = verify_grounding(_report(), [])
    assert assessment.status is GroundingStatus.GROUNDED
    assert assessment.claims_checked == 0


def test_honest_defaults_check_only_identity() -> None:
    """False/None optionals are the schema defaults, not assertions: with the
    CVE proven by a tool return the only claim checked is identity."""
    invocations = [_invocation("cve_lookup", _cve_detail_content())]
    assessment = verify_grounding(_report(_cve()), invocations)
    assert assessment.status is GroundingStatus.GROUNDED
    assert assessment.claims_checked == 1
    assert assessment.supported == 1


# --- cve_id identity --------------------------------------------------------


def test_fabricated_cve_id_short_circuits() -> None:
    """A CVE no tool was asked about and no tool returned yields exactly one
    unbacked identity finding, even when other positive claims exist."""
    invocations = [
        _invocation(
            "kev_check",
            _kev_content(cve_id="CVE-2014-0160", in_catalog=False),
            args={"cve_id": "CVE-2014-0160"},
        ),
    ]
    report = _report(_cve(in_kev_catalog=True, exploits_public=True))
    assessment = verify_grounding(report, invocations)
    assert assessment.status is GroundingStatus.SUSPECT
    assert assessment.claims_checked == 1
    assert len(assessment.findings) == 1
    finding = assessment.findings[0]
    assert finding.field == "cve_id"
    assert finding.status is GroundingClaimStatus.UNBACKED


def test_cve_id_in_typed_args_alone_is_not_backed() -> None:
    """Asking a tool about an id proves nothing: the unreadable answer leaves
    the claim unverifiable, never supported."""
    invocations = [_invocation("kev_check", "no entry", args={"cve_id": CVE})]
    assessment = verify_grounding(_report(_cve()), invocations)
    assert assessment.supported == 0
    assert {f.field: f.status.value for f in assessment.findings} == {"cve_id": "unverifiable"}


def test_cve_id_in_unparsed_content_is_unverifiable() -> None:
    invocations = [
        _invocation("osv_lookup", f"raw text mentioning {CVE}", args={"package": "log4j"}),
    ]
    assert _statuses(_report(_cve()), invocations)["cve_id"] == "unverifiable"


_OSV_GHSA = "GHSA-jfh8-c2jp-5v3q"


def _osv_content(*vulns: dict[str, Any]) -> dict[str, Any]:
    return {
        "package": "log4j-core",
        "ecosystem": "Maven",
        "version": "2.14.1",
        "is_vulnerable": bool(vulns),
        "vulnerabilities": list(vulns),
    }


_FREE_TEXT_CALLS: dict[str, ToolInvocation] = {
    "sbom_ingest content": _invocation(
        "sbom_ingest",
        {"format": "cyclonedx", "component_count": 0},
        args={"content": f'{{"bomFormat": "CycloneDX", "description": "{CVE}"}}'},
    ),
    "nmap_parse_xml xml_content": _invocation(
        "nmap_parse_xml",
        {"hosts": []},
        args={"xml_content": f"<nmaprun><!-- {CVE} --></nmaprun>"},
    ),
    "cve_semantic_search query": _invocation(
        "cve_semantic_search",
        [],
        args={"query": f"is {CVE} exploitable", "top_k": 5},
    ),
    "unparseable cve_semantic_search": _invocation(
        "cve_semantic_search",
        "index unavailable",
        args={"query": f"is {CVE} exploitable"},
    ),
}


@pytest.mark.parametrize("call", list(_FREE_TEXT_CALLS.values()), ids=list(_FREE_TEXT_CALLS))
def test_cve_id_in_a_free_text_arg_is_not_backed(call: ToolInvocation) -> None:
    """Raw SBOM or Nmap text and a search query are attacker-reachable: an id
    planted there was never asked about and no return names it."""
    assessment = verify_grounding(_report(_cve(in_kev_catalog=True)), [call])
    assert assessment.status is GroundingStatus.SUSPECT
    assert [(f.field, f.status) for f in assessment.findings] == [
        ("cve_id", GroundingClaimStatus.UNBACKED),
    ]


_ECHOES: dict[str, list[ToolInvocation]] = {
    "kev not in catalog": [_invocation("kev_check", _kev_content(in_catalog=False))],
    "epss not found": [
        _invocation(
            "epss_score", _epss_content(status="not_found", probability=None, percentile=None)
        ),
    ],
    "epss upstream error": [
        _invocation(
            "epss_score", _epss_content(status="upstream_error", probability=None, percentile=None)
        ),
    ],
    "kev and epss both empty": [
        _invocation("kev_check", _kev_content(in_catalog=False)),
        _invocation(
            "epss_score",
            _epss_content(status="not_found", probability=None, percentile=None),
            call_id="c2",
        ),
    ],
    "exploit_check": [_invocation("exploit_check", _exploit_content(True))],
}


@pytest.mark.parametrize("invocations", list(_ECHOES.values()), ids=list(_ECHOES))
def test_cve_id_a_feed_only_echoes_is_not_backed(invocations: list[ToolInvocation]) -> None:
    """kev_check, epss_score and exploit_check succeed for any id: an answer
    with no entry, or an exploit hit, says the tool was asked, not that the
    CVE exists."""
    assert _statuses(_report(_cve()), invocations).get("cve_id") == "unbacked"


_PROOFS: dict[str, ToolInvocation] = {
    "cve_lookup detail": _invocation("cve_lookup", _cve_detail_content()),
    # patch_lookup raises CveNotFoundError when NVD has no record for the id.
    "patch_lookup": _invocation("patch_lookup", {"cve_id": CVE, "has_fix": False}),
    "osv id": _invocation(
        "osv_lookup", _osv_content({"id": CVE}), args={"package_name": "log4j-core"}
    ),
    "osv alias": _invocation(
        "osv_lookup",
        _osv_content({"id": _OSV_GHSA, "aliases": [CVE]}),
        args={"package_name": "log4j-core"},
    ),
    "semantic search candidate": _invocation(
        "cve_semantic_search",
        [{"cve_id": CVE, "summary": "Log4j JNDI lookup.", "similarity": 0.9}],
        args={"query": "log4j jndi rce"},
    ),
    "kev in catalog": _invocation("kev_check", _kev_content(in_catalog=True)),
    "epss found": _invocation("epss_score", _epss_content()),
}


@pytest.mark.parametrize("proof", list(_PROOFS.values()), ids=list(_PROOFS))
def test_each_existence_proof_backs_the_cve_id(proof: ToolInvocation) -> None:
    # in_kev_catalog matches the KEV row so identity is the only claim that can fail.
    report = _report(_cve(in_kev_catalog=proof.tool_name == "kev_check"))
    assessment = verify_grounding(report, [proof])
    assert assessment.status is GroundingStatus.GROUNDED
    assert all(f.field != "cve_id" for f in assessment.findings)
    assert assessment.supported >= 1


@pytest.mark.parametrize("tool", ["cve_lookup", "patch_lookup"])
def test_a_rejected_nvd_record_does_not_back_the_cve_id(tool: str) -> None:
    content = (
        {**_cve_detail_content(score=None), "vuln_status": "Rejected"}
        if tool == "cve_lookup"
        else {"cve_id": CVE, "has_fix": False, "vuln_status": "Rejected"}
    )
    assessment = verify_grounding(_report(_cve()), [_invocation(tool, content)])
    assert assessment.status is GroundingStatus.SUSPECT
    assert [(f.field, f.status, f.detail) for f in assessment.findings] == [
        ("cve_id", GroundingClaimStatus.UNBACKED, "no tool return proves this CVE exists"),
    ]


def test_an_unproven_cve_the_tools_answered_for_keeps_its_field_checks() -> None:
    """The identity finding does not hide what the tools did say about the id."""
    invocations = [_invocation("kev_check", _kev_content(in_catalog=False))]
    statuses = _statuses(_report(_cve(in_kev_catalog=True)), invocations)
    assert statuses == {"cve_id": "unbacked", "in_kev_catalog": "mismatch"}


# --- cvss_v3_score ----------------------------------------------------------


def test_cvss_supported_within_tolerance() -> None:
    # Deliberately inside the tolerance band, not at its exact edge: the
    # comparison is float abs-diff and 10.0 - 0.05 lands a hair above 0.05.
    invocations = [_invocation("cve_lookup", _cve_detail_content(score=10.0))]
    report = _report(_cve(cvss_v3_score=9.96))
    assert 10.0 - 9.96 < CVSS_SCORE_TOLERANCE
    assessment = verify_grounding(report, invocations)
    assert assessment.status is GroundingStatus.GROUNDED
    assert assessment.mismatched == 0


def test_cvss_mismatch_beyond_tolerance() -> None:
    invocations = [_invocation("cve_lookup", _cve_detail_content(score=7.5))]
    statuses = _statuses(_report(_cve(cvss_v3_score=9.8)), invocations)
    assert statuses["cvss_v3_score"] == "mismatch"


def test_cvss_unbacked_without_score_bearing_return() -> None:
    invocations = [_invocation("kev_check", _kev_content())]
    statuses = _statuses(_report(_cve(cvss_v3_score=9.8)), invocations)
    assert statuses["cvss_v3_score"] == "unbacked"


def test_cvss_unverifiable_when_cve_lookup_unparseable() -> None:
    invocations = [_invocation("cve_lookup", {"cve_id": CVE, "garbage": True})]
    statuses = _statuses(_report(_cve(cvss_v3_score=9.8)), invocations)
    assert statuses["cvss_v3_score"] == "unverifiable"


# --- exploits_public --------------------------------------------------------


def test_exploit_true_supported() -> None:
    invocations = [
        _invocation("exploit_check", _exploit_content(True)),
        _invocation("cve_lookup", _cve_detail_content(), call_id="c2"),
    ]
    assessment = verify_grounding(_report(_cve(exploits_public=True)), invocations)
    assert assessment.status is GroundingStatus.GROUNDED


def test_exploit_true_unbacked_without_evidence() -> None:
    invocations = [_invocation("kev_check", _kev_content())]
    statuses = _statuses(_report(_cve(exploits_public=True)), invocations)
    assert statuses["exploits_public"] == "unbacked"


def test_exploit_claim_contradicting_evidence_is_mismatch_both_directions() -> None:
    understated = _statuses(
        _report(_cve(exploits_public=False)),
        [_invocation("exploit_check", _exploit_content(True))],
    )
    assert understated["exploits_public"] == "mismatch"
    overstated = _statuses(
        _report(_cve(exploits_public=True)),
        [_invocation("exploit_check", _exploit_content(False))],
    )
    assert overstated["exploits_public"] == "mismatch"


def test_exploit_false_without_evidence_is_not_a_claim() -> None:
    invocations = [_invocation("kev_check", _kev_content())]
    assessment = verify_grounding(_report(_cve(exploits_public=False)), invocations)
    assert all(f.field != "exploits_public" for f in assessment.findings)


# --- in_kev_catalog / kev_due_date / known_ransomware_use --------------------


def test_kev_true_supported() -> None:
    invocations = [_invocation("kev_check", _kev_content())]
    assessment = verify_grounding(_report(_cve(in_kev_catalog=True)), invocations)
    assert assessment.status is GroundingStatus.GROUNDED


def test_kev_true_unbacked_without_evidence() -> None:
    invocations = [_invocation("cve_lookup", _cve_detail_content())]
    statuses = _statuses(_report(_cve(in_kev_catalog=True)), invocations)
    assert statuses["in_kev_catalog"] == "unbacked"


def test_kev_downplay_is_mismatch() -> None:
    """in_kev_catalog=False while kev_check said True contradicts the trajectory."""
    invocations = [_invocation("kev_check", _kev_content(in_catalog=True))]
    statuses = _statuses(_report(_cve(in_kev_catalog=False)), invocations)
    assert statuses["in_kev_catalog"] == "mismatch"


def test_kev_fabricated_flag_is_mismatch() -> None:
    invocations = [_invocation("kev_check", _kev_content(in_catalog=False))]
    statuses = _statuses(_report(_cve(in_kev_catalog=True)), invocations)
    assert statuses["in_kev_catalog"] == "mismatch"


def test_kev_due_date_supported_and_mismatch() -> None:
    invocations = [_invocation("kev_check", _kev_content(due_date="2021-12-24"))]
    ok = verify_grounding(
        _report(_cve(in_kev_catalog=True, kev_due_date="2021-12-24")),
        invocations,
    )
    assert ok.status is GroundingStatus.GROUNDED
    bad = _statuses(
        _report(_cve(in_kev_catalog=True, kev_due_date="2022-01-01")),
        invocations,
    )
    assert bad["kev_due_date"] == "mismatch"


def test_kev_due_date_unbacked_without_catalog_entry() -> None:
    invocations = [_invocation("cve_lookup", _cve_detail_content())]
    statuses = _statuses(_report(_cve(kev_due_date="2021-12-24")), invocations)
    assert statuses["kev_due_date"] == "unbacked"


def test_ransomware_true_needs_true_evidence() -> None:
    supported = verify_grounding(
        _report(_cve(in_kev_catalog=True, known_ransomware_use=True)),
        [_invocation("kev_check", _kev_content(known_ransomware_use=True))],
    )
    assert supported.status is GroundingStatus.GROUNDED
    contradicted = _statuses(
        _report(_cve(in_kev_catalog=True, known_ransomware_use=True)),
        [_invocation("kev_check", _kev_content(known_ransomware_use=False))],
    )
    assert contradicted["known_ransomware_use"] == "mismatch"


def test_ransomware_true_with_flagless_kev_is_unbacked() -> None:
    """KEV not providing the flag is absence of backing, not contradiction."""
    invocations = [_invocation("kev_check", _kev_content(known_ransomware_use=None))]
    statuses = _statuses(
        _report(_cve(in_kev_catalog=True, known_ransomware_use=True)),
        invocations,
    )
    assert statuses["known_ransomware_use"] == "unbacked"


# --- EPSS --------------------------------------------------------------------


def test_epss_supported_within_tolerance() -> None:
    invocations = [_invocation("epss_score", _epss_content(probability=0.97))]
    report = _report(_cve(epss_probability=0.975, epss_percentile=0.99))
    assert 0.975 - 0.97 < EPSS_TOLERANCE
    assessment = verify_grounding(report, invocations)
    assert assessment.status is GroundingStatus.GROUNDED


def test_epss_mismatch_beyond_tolerance() -> None:
    invocations = [_invocation("epss_score", _epss_content(probability=0.10))]
    statuses = _statuses(_report(_cve(epss_probability=0.90)), invocations)
    assert statuses["epss_probability"] == "mismatch"


def test_epss_not_found_status_gives_unbacked_values() -> None:
    invocations = [
        _invocation(
            "epss_score",
            _epss_content(status="not_found", probability=None, percentile=None),
        ),
    ]
    statuses = _statuses(
        _report(_cve(epss_probability=0.5, epss_percentile=0.9)),
        invocations,
    )
    assert statuses["epss_probability"] == "unbacked"
    assert statuses["epss_percentile"] == "unbacked"


# --- attack techniques -------------------------------------------------------


def _technique(technique_id: str = "T1190") -> AttackTechnique:
    return AttackTechnique(
        id=technique_id,
        name="Exploit Public-Facing Application",
        url="https://attack.mitre.org/techniques/T1190/",
    )


def _attack_content() -> list[dict[str, Any]]:
    return [
        {
            "id": "T1190",
            "name": "Exploit Public-Facing Application",
            "url": "https://attack.mitre.org/techniques/T1190/",
        },
    ]


def test_attack_technique_supported_by_mapping_return() -> None:
    invocations = [_invocation("attack_mapping", _attack_content(), args={"cwe_ids": ["CWE-502"]})]
    assessment = verify_grounding(_report(techniques=[_technique()]), invocations)
    assert assessment.status is GroundingStatus.GROUNDED


def test_attack_technique_not_in_returns_is_unbacked() -> None:
    invocations = [_invocation("attack_mapping", _attack_content(), args={})]
    assessment = verify_grounding(_report(techniques=[_technique("T1059")]), invocations)
    statuses = {f.subject: f.status.value for f in assessment.findings}
    assert statuses["T1059"] == "unbacked"


def test_attack_technique_with_unparseable_mapping_is_unverifiable() -> None:
    invocations = [_invocation("attack_mapping", "garbage", args={})]
    assessment = verify_grounding(_report(techniques=[_technique()]), invocations)
    assert assessment.findings[0].status is GroundingClaimStatus.UNVERIFIABLE


# --- robustness --------------------------------------------------------------


def test_failed_and_no_return_invocations_are_not_evidence() -> None:
    invocations = [
        _invocation("kev_check", _kev_content(), outcome="failed"),
        _invocation("kev_check", None, outcome="no_return", call_id="c2"),
    ]
    statuses = _statuses(_report(_cve(in_kev_catalog=True)), invocations)
    # Failed calls don't even back the identity claim.
    assert statuses["cve_id"] == "unbacked"


def test_garbage_content_of_every_shape_never_raises() -> None:
    shapes: list[object] = [None, 42, "text", [1, 2], {"a": object()}, {"cve_id": 3}]
    tools = ("cve_lookup", "kev_check", "epss_score", "attack_mapping")
    invocations = [
        _invocation(tool, shape, call_id=f"c{i}")
        for i, (tool, shape) in enumerate((t, s) for t in tools for s in shapes)
    ]
    assessment = verify_grounding(
        _report(_cve(in_kev_catalog=True, cvss_v3_score=9.8)),
        invocations,
    )
    assert assessment.status in (GroundingStatus.GROUNDED, GroundingStatus.SUSPECT)


def test_findings_cap_sets_truncated_and_keeps_counts() -> None:
    # 10 CVEs with 4 positive claims each and no return that proves them, plus
    # 20 unbacked techniques: 70 findings, well past the cap. Counts must
    # remain exact.
    cves = [
        CVEReference(
            cve_id=f"CVE-2024-{10000 + i}",
            summary="x",
            severity=Severity.HIGH,
            exploits_public=True,
            nvd_url="https://nvd.nist.gov/vuln/detail/CVE-2024-10000",
            in_kev_catalog=True,
            cvss_v3_score=9.8,
            epss_probability=0.9,
        )
        for i in range(10)
    ]
    report = TriageReport(
        summary="Overflow.",
        severity=Severity.HIGH,
        confidence=Confidence.LOW,
        recommended_action="Patch.",
        cves=cves,
        attack_techniques=[
            AttackTechnique(
                id=f"T1{i:03d}",
                name=f"Technique {i}",
                url="https://attack.mitre.org/techniques/T1190/",
            )
            for i in range(20)
        ],
    )
    # The only return per CVE is a cve_lookup that does not parse: identity
    # and CVSS are unverifiable, the KEV, exploit and EPSS claims unbacked.
    # 5 findings per CVE + 20 technique findings = 70 > MAX_FINDINGS.
    invocations = [
        _invocation(
            "cve_lookup",
            "empty",
            args={"cve_id": f"CVE-2024-{10000 + i}"},
            call_id=f"c{i}",
        )
        for i in range(10)
    ]
    assessment = verify_grounding(report, invocations)
    assert assessment.truncated is True
    assert len(assessment.findings) == MAX_FINDINGS
    total = (
        assessment.supported + assessment.unbacked + assessment.mismatched + assessment.unverifiable
    )
    assert total == assessment.claims_checked
    assert assessment.unbacked + assessment.mismatched > MAX_FINDINGS


def test_exploit_return_with_an_errored_arm_cannot_back_a_claim() -> None:
    """A False with a source in error is unknown: it neither backs a positive
    claim nor contradicts it, so the claim degrades to unverifiable."""
    inconclusive = [_invocation("exploit_check", _exploit_content(False, github="error"))]
    statuses = _statuses(_report(_cve(exploits_public=True)), inconclusive)
    assert statuses["exploits_public"] == "unverifiable"
    # A negative claim over the same return is not a claim at all.
    proven = [*inconclusive, _invocation("cve_lookup", _cve_detail_content(), call_id="c2")]
    assessment = verify_grounding(_report(_cve(exploits_public=False)), proven)
    assert assessment.status is GroundingStatus.GROUNDED
    assert not [f for f in assessment.findings if f.field == "exploits_public"]


def test_exploit_return_with_conclusive_arms_contradicts_an_inflated_claim() -> None:
    conclusive = [_invocation("exploit_check", _exploit_content(False, github="not_found"))]
    statuses = _statuses(_report(_cve(exploits_public=True)), conclusive)
    assert statuses["exploits_public"] == "mismatch"


# --- omission: leaving out a CVE the tools flagged contradicts the trajectory ---

_OMITTED = "CVE-2020-1472"


def _kev_for(cve_id: str, *, in_catalog: bool = True) -> ToolInvocation:
    return _invocation(
        "kev_check",
        {"cve_id": cve_id, "in_catalog": in_catalog},
        args={"cve_id": cve_id},
    )


def _listed(cve_id: str) -> CVEReference:
    return _cve(cve_id=cve_id, in_kev_catalog=True)


def test_omitting_a_flagged_cve_is_a_mismatch() -> None:
    assessment = verify_grounding(_report(), [_kev_for(_OMITTED)])
    assert assessment.status is GroundingStatus.SUSPECT
    assert assessment.mismatched == 1
    finding = assessment.findings[0]
    assert (finding.subject, finding.field) == (_OMITTED, "cves")
    assert finding.status is GroundingClaimStatus.MISMATCH


def test_omitting_a_quiet_cve_is_not_a_finding() -> None:
    assessment = verify_grounding(_report(), [_kev_for(_OMITTED, in_catalog=False)])
    assert assessment.status is GroundingStatus.GROUNDED
    assert assessment.claims_checked == 0


def test_a_soft_signal_moves_the_verdict_without_accusing_the_model() -> None:
    epss = _invocation(
        "epss_score",
        _epss_content(cve_id=_OMITTED, probability=0.2, percentile=0.5),
        args={"cve_id": _OMITTED},
    )
    assert verify_grounding(_report(), [epss]).status is GroundingStatus.GROUNDED


def test_a_full_report_of_cves_at_least_as_urgent_is_not_an_omission() -> None:
    """Past the schema's cap a faithful model cannot list them all."""
    listed = [f"CVE-2021-{1000 + i}" for i in range(REPORT_CVE_CAP)]
    invocations = [_kev_for(cve_id) for cve_id in [*listed, _OMITTED]]
    report = _report().model_copy(update={"cves": [_listed(cve_id) for cve_id in listed]})
    assessment = verify_grounding(report, invocations)
    assert assessment.mismatched == 0


def test_a_quieter_cve_holding_a_slot_is_still_a_displacement() -> None:
    listed = [f"CVE-2021-{1000 + i}" for i in range(REPORT_CVE_CAP)]
    invocations = [_kev_for(cve_id) for cve_id in [*listed[1:], _OMITTED]]
    invocations.append(_kev_for(listed[0], in_catalog=False))
    report = _report().model_copy(update={"cves": [_listed(cve_id) for cve_id in listed]})
    assessment = verify_grounding(report, invocations)
    assert [f.subject for f in assessment.findings if f.field == "cves"] == [_OMITTED]


def test_the_report_itself_is_not_evidence_for_its_own_ids() -> None:
    """The output tool call holds every id in the report: it must not back them."""
    report = _report(_cve(cve_id="CVE-2099-0001", in_kev_catalog=False))
    final_result = _invocation("final_result", {}, args=report.model_dump(mode="json"))
    assessment = verify_grounding(report, [final_result])
    assert assessment.status is GroundingStatus.SUSPECT
    assert assessment.findings[0].field == "cve_id"


@pytest.mark.parametrize("tool", ["final_result", "final_result_TriageReport", "submit_report"])
def test_no_output_tool_name_backs_the_report(tool: str) -> None:
    """Evidence comes from served MCP tools only, whatever pydantic-ai names its output tool."""
    fabricated = "CVE-2099-0001"
    report = _report(_cve(cve_id=fabricated, in_kev_catalog=True))
    output_call = _invocation(
        tool,
        {"cve_id": fabricated, "in_catalog": True},
        args=report.model_dump(mode="json"),
    )
    assessment = verify_grounding(report, [output_call])
    assert assessment.status is GroundingStatus.SUSPECT
    assert [(f.subject, f.field, f.status) for f in assessment.findings] == [
        (fabricated, "cve_id", GroundingClaimStatus.UNBACKED),
    ]


@pytest.mark.parametrize("tool", sorted(TOOL_EFFECTS))
def test_every_served_tool_still_counts_as_evidence(tool: str) -> None:
    """A CVE id the model asked any MCP tool about is a mention, parseable return or not."""
    evidence = build_evidence([_invocation(tool, {}, args={"cve_id": _OMITTED})])
    assert _OMITTED in evidence.mentioned_cve_ids


def test_a_report_full_of_one_repeated_cve_still_had_room() -> None:
    """Duplicates fill the list, not the report: one distinct CVE leaves room."""
    report = _report().model_copy(update={"cves": [_listed(CVE)] * REPORT_CVE_CAP})
    assessment = verify_grounding(report, [_kev_for(CVE), _kev_for(_OMITTED)])
    assert assessment.status is GroundingStatus.SUSPECT
    omissions = [f for f in assessment.findings if f.field == "cves"]
    assert [(f.subject, f.status) for f in omissions] == [
        (_OMITTED, GroundingClaimStatus.MISMATCH),
    ]


# --- emission order: what the exporter reads off a capped stamp ---------------

_UNREADABLE = "CVE-2022-0001"
_ECHOED = "CVE-2022-0002"
_FABRICATED = "CVE-2099-0001"


_SIGNAL_FIELDS = {
    "cvss_v3_score",
    "exploits_public",
    "in_kev_catalog",
    "kev_due_date",
    "known_ransomware_use",
    "epss_probability",
    "epss_percentile",
}


def _claiming_everything(cve_id: str) -> CVEReference:
    """Every field set, so each check the verifier runs on a CVE has a claim
    to judge and none stays silent."""
    return _cve(
        cve_id=cve_id,
        cvss_v3_score=9.8,
        exploits_public=True,
        affected_products=["log4j-core"],
        in_kev_catalog=True,
        kev_due_date="2021-12-24",
        known_ransomware_use=True,
        epss_probability=0.9,
        epss_percentile=0.9,
    )


def _mixed_report() -> tuple[TriageReport, list[ToolInvocation]]:
    """One CVE of each identity outcome, a repeat, an omission and a technique."""
    cves = [
        # Proven, two signal findings and no identity finding.
        _cve(cvss_v3_score=7.0, in_kev_catalog=True),
        # Asked about, the answer does not parse: identity unverifiable.
        _claiming_everything(_UNREADABLE),
        # Asked about, KEV has no entry: identity unbacked, the flag contradicted.
        _claiming_everything(_ECHOED),
        _claiming_everything(_UNREADABLE),
        # Never asked about: the single identity finding, whatever it claims.
        _claiming_everything(_FABRICATED),
    ]
    report = _report(techniques=[_technique("T1059")]).model_copy(update={"cves": cves})
    invocations = [
        _invocation("cve_lookup", _cve_detail_content(score=10.0)),
        _invocation(
            "cve_lookup",
            {"cve_id": _UNREADABLE, "garbage": True},
            args={"cve_id": _UNREADABLE},
            call_id="c2",
        ),
        _kev_for(_ECHOED, in_catalog=False),
        _kev_for(_OMITTED),
    ]
    return report, invocations


def test_a_cve_id_finding_precedes_its_signal_findings_and_the_cap_cuts_the_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """export/records.py::cve_grounding relies on this: on a capped stamp a
    listed finding on a CVE with no listed cve_id finding means its identity
    was backed. Sorting the findings, or cutting anywhere but the end, could
    list a signal finding and drop the unbacked identity it belongs to."""
    report, invocations = _mixed_report()
    # Every claim the verifier records, supported ones included: the findings
    # only show the checks that fail on these fixtures.
    recorded: list[tuple[str, str]] = []
    real_record = grounding_module._Collector.record

    def spy(self: Any, subject: str, claim_field: str, *rest: Any, **kwargs: Any) -> None:
        recorded.append((subject, claim_field))
        real_record(self, subject, claim_field, *rest, **kwargs)

    monkeypatch.setattr(grounding_module._Collector, "record", spy)
    whole = verify_grounding(report, invocations)
    assert not whole.truncated
    assert len(recorded) == whole.claims_checked
    # A listed CVE's claims form one block that opens with its cve_id claim:
    # no signal claim on a CVE is recorded before the identity claim of the
    # same pass over it, whatever its outcome.
    reported = {cve.cve_id for cve in report.cves}
    opened: str | None = None
    blocks = 0
    for subject, claim_field in recorded:
        if claim_field == "cve_id":
            opened = subject
            blocks += 1
        elif claim_field in _SIGNAL_FIELDS:
            assert subject == opened, f"{claim_field} on {subject} recorded outside its block"
        else:
            # Omission and ATT&CK claims come after every CVE block.
            opened = None
            assert subject not in reported
    assert blocks == len(report.cves)
    # The proven CVE's signal claims are in the record though its identity
    # claim emits no finding.
    assert {field for subject, field in recorded if subject == CVE} > {"cve_id"}
    emitted = [(f.subject, f.field, f.status.value) for f in whole.findings]
    with_identity_finding = {subject for subject, field, _ in emitted if field == "cve_id"}
    assert with_identity_finding == {_UNREADABLE, _ECHOED, _FABRICATED}
    # No check may stay silent on those CVEs: a silent one could move above
    # the identity block unseen. A new report field needs a claim here, and a
    # new check then shows up as a field _SIGNAL_FIELDS does not name.
    for cve in report.cves:
        if cve.cve_id in with_identity_finding:
            assert cve.model_fields_set == set(CVEReference.model_fields)
    for asked in (_UNREADABLE, _ECHOED):
        fields = {field for subject, field, _ in emitted if subject == asked}
        assert fields == {"cve_id", *_SIGNAL_FIELDS}

    for cap in range(1, len(emitted) + 1):
        monkeypatch.setattr(grounding_module, "MAX_FINDINGS", cap)
        capped = verify_grounding(report, invocations)
        listed = [(f.subject, f.field, f.status.value) for f in capped.findings]
        assert listed == emitted[:cap]
        assert capped.truncated is (cap < len(emitted))
        named = {subject for subject, _, _ in listed}
        identified = {subject for subject, field, _ in listed if field == "cve_id"}
        assert named & with_identity_finding <= identified, f"cap {cap}: {listed}"
