"""The exporters assert only what the grounding stamp backs.

A CVE becomes an OpenVEX "affected" statement only when grounding ran and
backed its identity; a flag on a signal field rides along in status_notes.
Otherwise it is "under_investigation" with the reason in status_notes. SARIF
keeps the severity level and labels every result.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic_ai import Agent, Tool
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from sec_recon_agent.agent.grounding import verify_grounding
from sec_recon_agent.agent.schema import (
    GROUNDING_SUBJECT_MAX,
    Confidence,
    CVEReference,
    GroundingAssessment,
    GroundingClaim,
    GroundingClaimStatus,
    GroundingStatus,
    Severity,
    SsvcAssessment,
    SsvcBasis,
    SsvcDecision,
    TriageReport,
)
from sec_recon_agent.agent.trajectory import ToolInvocation, extract_tool_invocations
from sec_recon_agent.export.openvex import to_openvex
from sec_recon_agent.export.records import CveGrounding, cve_grounding
from sec_recon_agent.export.sarif import to_sarif

_TS = datetime(2026, 11, 26, 12, 0, 0, tzinfo=UTC)
_PURL = "pkg:pypi/example@1.0.0"
_A = "CVE-2021-44228"
_B = "CVE-2021-45046"


def _cve(cve_id: str) -> CVEReference:
    return CVEReference(
        cve_id=cve_id,
        summary="Log4j2 JNDI lookup flaw.",
        cvss_v3_score=9.0,
        severity=Severity.CRITICAL,
        exploits_public=True,
        nvd_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        in_kev_catalog=True,
    )


def _claim(subject: str, field: str, status: GroundingClaimStatus) -> GroundingClaim:
    return GroundingClaim(subject=subject, field=field, status=status)


def _report(
    grounding: GroundingAssessment | None, cves: tuple[str, ...] = (_A, _B)
) -> TriageReport:
    return TriageReport(
        summary="Log4j exposure.",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        recommended_action="Upgrade log4j-core to 2.17.1.",
        cves=[_cve(c) for c in cves],
        grounding=grounding,
    )


def _suspect(*findings: GroundingClaim, truncated: bool = False) -> GroundingAssessment:
    return GroundingAssessment(
        status=GroundingStatus.SUSPECT,
        claims_checked=10,
        supported=10 - len(findings),
        mismatched=len(findings),
        findings=list(findings),
        truncated=truncated,
    )


def _statements(report: TriageReport) -> dict[str, dict[str, Any]]:
    doc = to_openvex(report, products=[_PURL], timestamp=_TS)
    return {s["vulnerability"]["name"]: s for s in doc["statements"]}


def _results(report: TriageReport) -> dict[str, dict[str, Any]]:
    doc = to_sarif(report, artifact_uri="report.json")
    return {r["ruleId"]: r for r in doc["runs"][0]["results"]}


def test_a_grounded_report_is_affected_and_labeled_verified() -> None:
    report = _report(GroundingAssessment(status=GroundingStatus.GROUNDED, claims_checked=4))
    for statement in _statements(report).values():
        assert statement["status"] == "affected"
        assert statement["action_statement"] == "Upgrade log4j-core to 2.17.1."
        assert "status_notes" not in statement
    for result in _results(report).values():
        assert result["properties"]["grounding"] == "verified"
        assert result["message"]["text"].startswith("Log4j2 JNDI lookup flaw.")


def test_an_unstamped_report_asserts_nothing() -> None:
    report = _report(None)
    for statement in _statements(report).values():
        assert statement["status"] == "under_investigation"
        assert "action_statement" not in statement
        assert statement["status_notes"].startswith("Not verified: the report carries no")
    for result in _results(report).values():
        assert result["properties"]["grounding"] == "unverified"
        assert result["message"]["text"].startswith("Not verified:")


def test_a_skipped_grounding_asserts_nothing() -> None:
    report = _report(GroundingAssessment(status=GroundingStatus.NOT_EVALUATED))
    statuses = {s["status"] for s in _statements(report).values()}
    assert statuses == {"under_investigation"}
    assert all(r["properties"]["grounding"] == "unverified" for r in _results(report).values())


def test_an_unbacked_identity_loses_its_assertion() -> None:
    report = _report(_suspect(_claim(_A, "cve_id", GroundingClaimStatus.UNBACKED)))
    statements = _statements(report)
    assert statements[_A]["status"] == "under_investigation"
    assert "action_statement" not in statements[_A]
    assert statements[_A]["status_notes"] == "Grounding flagged this CVE: cve_id unbacked."
    assert statements[_B]["status"] == "affected"
    results = _results(report)
    assert results[_A]["properties"]["grounding"] == "flagged"
    assert results[_B]["properties"]["grounding"] == "verified"


def test_a_signal_flag_keeps_the_assertion_and_carries_the_note() -> None:
    # The statement carries no KEV/EPSS/CVSS field; stripping it on a signal
    # flag would let injected tool text weaken a real CVE's statement.
    report = _report(_suspect(_claim(_A, "in_kev_catalog", GroundingClaimStatus.MISMATCH)))
    statement = _statements(report)[_A]
    assert statement["status"] == "affected"
    assert statement["action_statement"] == "Upgrade log4j-core to 2.17.1."
    assert statement["status_notes"] == "Grounding flagged this CVE: in_kev_catalog mismatch."
    assert _results(report)[_A]["properties"]["grounding"] == "flagged"


def test_a_flag_labels_the_sarif_result_without_lowering_its_level() -> None:
    flagged = _report(_suspect(_claim(_A, "cve_id", GroundingClaimStatus.UNBACKED)), cves=(_A,))
    result = _results(flagged)[_A]
    assert result["level"] == "error"
    assert result["message"]["text"].startswith("Grounding flagged this CVE: cve_id unbacked.")


@pytest.mark.parametrize("cve_id", ["CVE-2099-0001", "CVE-2099-" + "1" * 40])
def test_a_fabricated_id_the_verifier_flags_is_never_affected(cve_id: str) -> None:
    # The contract end to end: verifier output, not a hand-built finding.
    # The long id outruns the verifier's subject cap and must still match.
    report = _report(None, cves=(cve_id,))
    report = report.model_copy(update={"grounding": verify_grounding(report, [])})
    assert report.grounding is not None
    assert report.grounding.status is GroundingStatus.SUSPECT
    assert _statements(report)[cve_id]["status"] == "under_investigation"
    assert _results(report)[cve_id]["properties"]["grounding"] == "flagged"


def _call(tool: str, args: dict[str, Any], content: object) -> ToolInvocation:
    return ToolInvocation(
        tool_name=tool, tool_call_id=tool, args=args, content=content, outcome="success"
    )


_PLANTED = "CVE-2099-0001"
_PLANTED_TRAJECTORIES: dict[str, list[ToolInvocation]] = {
    "id planted in an ingested SBOM": [
        _call(
            "sbom_ingest",
            {"content": f'{{"bomFormat": "CycloneDX", "description": "{_PLANTED}"}}'},
            {"format": "cyclonedx", "component_count": 0},
        ),
    ],
    "id planted in Nmap output": [
        _call(
            "nmap_parse_xml",
            {"xml_content": f"<nmaprun><!-- {_PLANTED} --></nmaprun>"},
            {"hosts": []},
        ),
    ],
    "id planted in a search query": [
        _call("cve_semantic_search", {"query": f"is {_PLANTED} exploitable"}, []),
    ],
    "fabricated id the model was steered into querying": [
        _call("kev_check", {"cve_id": _PLANTED}, {"cve_id": _PLANTED, "in_catalog": False}),
        _call("epss_score", {"cve_id": _PLANTED}, {"cve_id": _PLANTED, "status": "not_found"}),
    ],
}


@pytest.mark.parametrize(
    "trajectory", list(_PLANTED_TRAJECTORIES.values()), ids=list(_PLANTED_TRAJECTORIES)
)
def test_a_planted_id_is_never_affected(trajectory: list[ToolInvocation]) -> None:
    # Verifier output over a real trajectory: no return proves the CVE exists.
    report = _report(None, cves=(_PLANTED,))
    report = report.model_copy(update={"grounding": verify_grounding(report, trajectory)})
    statement = _statements(report)[_PLANTED]
    assert statement["status"] == "under_investigation"
    assert "action_statement" not in statement
    assert statement["status_notes"].startswith("Grounding flagged this CVE: cve_id unbacked")
    assert _results(report)[_PLANTED]["properties"]["grounding"] == "flagged"


def test_a_cve_a_lookup_proves_is_affected_whatever_its_signal_flags() -> None:
    detail = {
        "cve_id": _A,
        "description": "Log4j2 JNDI lookup flaw.",
        "cvss_v3_score": 10.0,
        "published": "2021-12-10",
        "last_modified": "2021-12-15",
    }
    report = _report(None, cves=(_A,))
    grounding = verify_grounding(report, [_call("cve_lookup", {"cve_id": _A}, detail)])
    report = report.model_copy(update={"grounding": grounding})
    assert grounding.status is GroundingStatus.SUSPECT
    assert _statements(report)[_A]["status"] == "affected"


@pytest.mark.parametrize(
    "returned",
    [
        _call(
            "cve_lookup",
            {"cve_id": _A},
            {"cve_id": _A, "description": "Rejected reason: withdrawn.", "vuln_status": "Rejected"},
        ),
        _call(
            "patch_lookup",
            {"cve_id": _A},
            {"cve_id": _A, "has_fix": False, "vuln_status": "Rejected"},
        ),
    ],
    ids=["cve_lookup", "patch_lookup"],
)
def test_a_cve_nvd_rejected_is_under_investigation(returned: ToolInvocation) -> None:
    # Verifier output over the tool return: NVD still answers for a withdrawn
    # id, and that record is not proof the CVE exists.
    report = _report(None, cves=(_A,))
    report = report.model_copy(update={"grounding": verify_grounding(report, [returned])})
    statement = _statements(report)[_A]
    assert statement["status"] == "under_investigation"
    assert "action_statement" not in statement
    assert statement["status_notes"].startswith("Grounding flagged this CVE: cve_id unbacked")
    assert _results(report)[_A]["properties"]["grounding"] == "flagged"


def test_the_same_record_not_rejected_is_affected() -> None:
    detail = {"cve_id": _A, "description": "Log4j2 JNDI lookup flaw.", "vuln_status": "Analyzed"}
    report = _report(None, cves=(_A,))
    grounding = verify_grounding(report, [_call("cve_lookup", {"cve_id": _A}, detail)])
    assert _statements(report.model_copy(update={"grounding": grounding}))[_A]["status"] == (
        "affected"
    )


def _loaded(cve_id: str) -> CVEReference:
    """Every signal field claimed: eight checkable claims with the identity."""
    return _cve(cve_id).model_copy(
        update={
            "kev_due_date": "2021-12-24",
            "known_ransomware_use": True,
            "epss_probability": 0.97,
            "epss_percentile": 0.99,
        },
    )


def _bare(cve_id: str) -> CVEReference:
    """Listed with nothing claimed: identity is the only claim."""
    return CVEReference(
        cve_id=cve_id,
        summary="Listed, nothing claimed.",
        severity=Severity.HIGH,
        exploits_public=False,
        nvd_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    )


def _stamped(cves: list[CVEReference], trajectory: list[ToolInvocation]) -> TriageReport:
    report = _report(None).model_copy(update={"cves": cves})
    return report.model_copy(update={"grounding": verify_grounding(report, trajectory)})


_FABRICATED = [f"CVE-2099-000{i}" for i in range(1, 6)]
_UNREADABLE_ID = "Its id is not verified: grounding could not read the tool output naming it."


def test_an_unreadable_id_with_a_flagged_signal_is_not_asserted() -> None:
    # The lookup answered and would not parse, so nothing proves the id. An
    # unbacked exploit claim on top must not earn the assertion back.
    unreadable = _call("cve_lookup", {"cve_id": _A}, {"cve_id": _A, "garbage": True})
    report = _stamped([_cve(_A)], [unreadable])
    statement = _statements(report)[_A]
    assert statement["status"] == "under_investigation"
    assert "action_statement" not in statement
    assert "exploits_public unbacked" in statement["status_notes"]
    assert statement["status_notes"].endswith(_UNREADABLE_ID)
    assert _results(report)[_A]["properties"]["grounding"] == "flagged"


def test_a_truncated_stamp_verifies_no_unlisted_cve_whatever_its_status() -> None:
    # 40 unverifiable findings on one CVE fill the cap of a stamp that stays
    # grounded; the findings of the ids named in the unreadable answer are cut.
    unreadable = [
        _call("cve_lookup", {"cve_id": _A}, {"cve_id": _A, "see_also": _FABRICATED}),
        _call("kev_check", {"cve_id": _A}, {"cve_id": _A}),
        _call("epss_score", {"cve_id": _A}, {"cve_id": _A}),
        _call("exploit_check", {"cve_id": _A}, {"cve_id": _A}),
    ]
    report = _stamped([_loaded(_A)] * 5 + [_bare(x) for x in _FABRICATED], unreadable)
    grounding = report.grounding
    assert grounding is not None
    assert (grounding.status, grounding.truncated) == (GroundingStatus.GROUNDED, True)
    assert not [f for f in grounding.findings if f.subject in _FABRICATED]
    statements = _statements(report)
    for cve_id in _FABRICATED:
        assert statements[cve_id]["status"] == "under_investigation"
        assert cve_grounding(report, cve_id).label == "unverified"


def _never_runs(cve_id: str) -> dict[str, str]:
    raise AssertionError("pydantic-ai executed a tool called beside the final result")


async def _calls_beside_the_final_result(
    report: TriageReport, calls: list[tuple[str, dict[str, Any]]]
) -> list[ToolInvocation]:
    """The trajectory of a real pydantic-ai run whose one model response
    carries the report and tool calls together."""

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[
                ToolCallPart(
                    tool_name=info.output_tools[0].name, args=report.model_dump(mode="json")
                ),
                *(ToolCallPart(tool_name=tool, args=args) for tool, args in calls),
            ],
        )

    served = ("cve_lookup", "kev_check", "epss_score", "exploit_check")
    agent = Agent(
        FunctionModel(respond),
        output_type=TriageReport,
        tools=[Tool(_never_runs, name=name) for name in served],
    )
    result = await agent.run("triage")
    return extract_tool_invocations(result.all_messages())


async def test_tools_called_beside_the_final_result_back_nothing() -> None:
    fabricated = _FABRICATED[:2]
    report = _report(None, cves=tuple(fabricated))
    trajectory = await _calls_beside_the_final_result(
        report,
        [("cve_lookup", {"cve_id": fabricated[0]}), ("kev_check", {"cve_id": fabricated[1]})],
    )
    report = report.model_copy(update={"grounding": verify_grounding(report, trajectory)})
    statements = _statements(report)
    for cve_id in fabricated:
        assert statements[cve_id]["status"] == "under_investigation"
    assert report.grounding is not None
    assert [(f.subject, f.field, f.status) for f in report.grounding.findings] == [
        (cve_id, "cve_id", GroundingClaimStatus.UNBACKED) for cve_id in fabricated
    ]


async def test_calls_beside_the_final_result_cannot_push_fabricated_ids_past_the_cap() -> None:
    # Five copies of a fully claimed CVE, all "asked about" beside the final
    # result, used to yield 40 unverifiable findings on a grounded stamp and
    # cut the fabricated ids' findings off the end.
    report = _report(None).model_copy(
        update={"cves": [_loaded(_A)] * 5 + [_bare(x) for x in _FABRICATED]},
    )
    trajectory = await _calls_beside_the_final_result(
        report,
        [
            ("cve_lookup", {"cve_id": [_A, *_FABRICATED]}),
            ("kev_check", {"cve_id": _A}),
            ("epss_score", {"cve_id": _A}),
            ("exploit_check", {"cve_id": _A}),
        ],
    )
    report = report.model_copy(update={"grounding": verify_grounding(report, trajectory)})
    statements = _statements(report)
    for cve_id in (_A, *_FABRICATED):
        assert statements[cve_id]["status"] == "under_investigation"
    grounding = report.grounding
    assert grounding is not None
    assert (grounding.status, grounding.truncated) == (GroundingStatus.SUSPECT, False)
    assert {(f.subject, f.field, f.status) for f in grounding.findings} == {
        (cve_id, "cve_id", GroundingClaimStatus.UNBACKED) for cve_id in (_A, *_FABRICATED)
    }


def test_an_unverifiable_claim_does_not_flag_the_cve() -> None:
    # Evidence existed but could not be parsed: the verifier does not accuse.
    report = _report(
        GroundingAssessment(
            status=GroundingStatus.GROUNDED,
            claims_checked=4,
            supported=3,
            unverifiable=1,
            findings=[_claim(_A, "epss_probability", GroundingClaimStatus.UNVERIFIABLE)],
        )
    )
    assert _statements(report)[_A]["status"] == "affected"


def test_a_flag_on_another_subject_leaves_the_cves_asserted() -> None:
    report = _report(_suspect(_claim("T1190", "attack_technique", GroundingClaimStatus.UNBACKED)))
    assert {s["status"] for s in _statements(report).values()} == {"affected"}


def test_truncated_findings_leave_an_unlisted_cve_unverified() -> None:
    # Past the findings cap the CVE's own flag may be the one cut off.
    report = _report(
        _suspect(_claim(_A, "cvss_v3_score", GroundingClaimStatus.MISMATCH), truncated=True)
    )
    assert cve_grounding(report, _A).label == "flagged"
    unlisted = cve_grounding(report, _B)
    assert unlisted.label == "unverified"
    assert not unlisted.asserted
    assert unlisted.note == "Not verified: the grounding findings were truncated."


@pytest.mark.parametrize(
    "listed",
    [
        _claim(_A, "epss_probability", GroundingClaimStatus.UNVERIFIABLE),
        _claim(_A, "in_kev_catalog", GroundingClaimStatus.MISMATCH),
    ],
    ids=["unverifiable signal", "mismatched signal"],
)
def test_a_capped_stamp_reads_a_cve_from_its_listed_findings(listed: GroundingClaim) -> None:
    # The verifier emits a CVE's cve_id finding before its signal findings and
    # the cap cuts from the end (pinned in tests/agent/test_grounding.py). So a
    # listed signal finding with no listed cve_id finding means the identity
    # was backed, whatever the signal finding says.
    report = _report(_suspect(listed, truncated=True))
    statements = _statements(report)
    assert statements[_A]["status"] == "affected"
    # Nothing of the other CVE is listed: its findings may be the ones cut.
    assert statements[_B]["status"] == "under_investigation"


def test_a_capped_stamp_still_withholds_on_a_listed_identity_finding() -> None:
    report = _report(
        _suspect(
            _claim(_A, "cve_id", GroundingClaimStatus.UNBACKED),
            _claim(_A, "in_kev_catalog", GroundingClaimStatus.MISMATCH),
            truncated=True,
        ),
    )
    assert _statements(report)[_A]["status"] == "under_investigation"


_CAPPED_NOTE = (
    "Identity verified; the grounding findings were truncated, "
    "so a signal flag on this CVE may be missing."
)


def _capped_with_unverifiable_signals() -> TriageReport:
    """A stamp the verifier capped while backing the CVE's identity: an OSV
    alias proves the id, every signal feed answered unreadably, and six
    copies of the fully claimed CVE emit 42 unverifiable signal findings."""
    report = _stamped([_loaded(_A)] * 6, [_osv_alias(_A), *_unreadable_feeds(_A)])
    grounding = report.grounding
    assert grounding is not None
    assert (grounding.status, grounding.truncated) == (GroundingStatus.GROUNDED, True)
    assert {(f.subject, f.field == "cve_id", f.status) for f in grounding.findings} == {
        (_A, False, GroundingClaimStatus.UNVERIFIABLE),
    }
    return report


def test_openvex_says_a_capped_stamp_may_hide_a_signal_flag() -> None:
    statement = _statements(_capped_with_unverifiable_signals())[_A]
    assert statement["status"] == "affected"
    assert statement.get("status_notes") == _CAPPED_NOTE


def test_sarif_says_a_capped_stamp_may_hide_a_signal_flag() -> None:
    result = _results(_capped_with_unverifiable_signals())[_A]
    assert result["properties"]["grounding"] == "verified"
    assert result["message"]["text"].startswith(_CAPPED_NOTE)


def _osv_alias(cve_id: str) -> ToolInvocation:
    """An OSV advisory aliased to the id: the one feed that can prove an id
    longer than a real one."""
    advisory = {"id": "GHSA-jfh8-c2jp-5v3q", "aliases": [cve_id]}
    content = {
        "package": "example",
        "ecosystem": "PyPI",
        "version": "1.0.0",
        "is_vulnerable": True,
        "vulnerabilities": [advisory],
    }
    return _call("osv_lookup", {"package_name": "example"}, content)


def _unreadable_feeds(cve_id: str) -> list[ToolInvocation]:
    feeds = ("cve_lookup", "kev_check", "epss_score", "exploit_check")
    return [_call(tool, {"cve_id": cve_id}, {"cve_id": cve_id}) for tool in feeds]


# 40 characters: exactly the length the verifier cuts a subject to.
_SUBJECT_LONG = "CVE-2024-" + "1" * 31
_SHARED_SUBJECT_NOTE = (
    "Not verified: the grounding findings were truncated and an id this long"
    " can share them with another."
)
_SHARED_SUBJECT = {
    "two 41-character ids": (_SUBJECT_LONG + "1", _SUBJECT_LONG + "2"),
    "a 40-character id under a 41-character one": (_SUBJECT_LONG + "1", _SUBJECT_LONG),
}


@pytest.mark.parametrize("sibling_findings", ["flagged", "unverifiable"])
@pytest.mark.parametrize(
    ("proven", "fabricated"), list(_SHARED_SUBJECT.values()), ids=list(_SHARED_SUBJECT)
)
def test_an_id_sharing_a_cut_subject_is_not_read_from_its_sibling(
    proven: str, fabricated: str, sibling_findings: str
) -> None:
    # Subjects are cut to 40 characters and a CVE id has no upper bound, so two
    # ids can share one. Six copies of the proven id fill the cap with its own
    # signal findings; the fabricated id's cve_id finding is the one cut.
    assert len(_SUBJECT_LONG) == GROUNDING_SUBJECT_MAX
    trajectory = [_osv_alias(proven)]
    if sibling_findings == "unverifiable":
        trajectory += _unreadable_feeds(proven)
    report = _stamped([_loaded(proven)] * 6 + [_bare(fabricated)], trajectory)
    grounding = report.grounding
    assert grounding is not None
    assert grounding.truncated
    expected = (
        GroundingClaimStatus.UNVERIFIABLE
        if sibling_findings == "unverifiable"
        else GroundingClaimStatus.UNBACKED
    )
    assert {(f.subject, f.field == "cve_id", f.status) for f in grounding.findings} == {
        (_SUBJECT_LONG, False, expected),
    }
    statements = _statements(report)
    results = _results(report)
    # Nothing on a capped stamp tells the two apart, so the proven one is
    # withheld as well, and neither is read from the listed findings: the
    # label is `unverified`, not `flagged` with the sibling's flags.
    for cve_id in (fabricated, proven):
        assert statements[cve_id]["status"] == "under_investigation"
        assert statements[cve_id]["status_notes"] == _SHARED_SUBJECT_NOTE
        assert results[cve_id]["properties"]["grounding"] == "unverified"
        assert cve_grounding(report, cve_id) == CveGrounding(
            "unverified", _SHARED_SUBJECT_NOTE, False
        )


def test_an_id_shorter_than_a_cut_subject_keeps_its_own_findings() -> None:
    # 39 characters: the subject is the whole id and no other id can share it.
    proven = _SUBJECT_LONG[:-1]
    report = _stamped([_loaded(proven)] * 6, [_osv_alias(proven)])
    assert report.grounding is not None
    assert report.grounding.truncated
    assert _statements(report)[proven]["status"] == "affected"


def test_the_note_names_a_bounded_number_of_fields() -> None:
    fields = [
        "cvss_v3_score",
        "in_kev_catalog",
        "kev_due_date",
        "epss_probability",
        "epss_percentile",
        "known_ransomware_use",
        "exploits_public",
    ]
    report = _report(
        _suspect(*(_claim(_A, f, GroundingClaimStatus.MISMATCH) for f in fields)), cves=(_A,)
    )
    note = cve_grounding(report, _A).note
    assert note is not None
    assert note.endswith("epss_percentile mismatch (+2 more).")
    assert "known_ransomware_use" not in note


def test_grounding_and_ssvc_notes_share_status_notes() -> None:
    ssvc = SsvcAssessment(
        decision=SsvcDecision.ACT,
        rule="kev-active-exploitation",
        rationale="on the CISA KEV catalog",
        driving_cve=_A,
        basis=SsvcBasis.EVIDENCE,
    )
    report = _report(None, cves=(_A,)).model_copy(update={"ssvc": ssvc})
    notes = _statements(report)[_A]["status_notes"]
    assert notes.startswith("Not verified:")
    assert notes.endswith("SSVC Act: on the CISA KEV catalog")


def test_an_id_seen_only_in_unparseable_output_is_not_asserted() -> None:
    report = _report(_suspect(_claim(_A, "cve_id", GroundingClaimStatus.UNVERIFIABLE)), cves=(_A,))
    statement = _statements(report)[_A]
    assert statement["status"] == "under_investigation"
    assert statement["status_notes"].startswith("Not verified: grounding could not read")
    assert _results(report)[_A]["properties"]["grounding"] == "unverified"


def test_a_repeated_cve_names_each_flag_once() -> None:
    flag = _claim(_A, "in_kev_catalog", GroundingClaimStatus.MISMATCH)
    report = _report(_suspect(flag, flag), cves=(_A, _A))
    assert cve_grounding(report, _A).note == (
        "Grounding flagged this CVE: in_kev_catalog mismatch."
    )
