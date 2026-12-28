"""Tests for the shared trajectory evidence index."""

import pytest

from sec_recon_agent.agent.evidence import build_evidence
from sec_recon_agent.agent.trajectory import ToolInvocation

CVE = "CVE-2021-44228"


def _invocation(
    tool: str,
    content: object,
    *,
    outcome: str = "success",
    args: dict[str, object] | None = None,
) -> ToolInvocation:
    return ToolInvocation(
        tool_name=tool,
        tool_call_id=f"{tool}-1",
        args=args if args is not None else {"cve_id": CVE},
        content=content,
        outcome=outcome,  # type: ignore[arg-type]
    )


def test_only_successful_returns_are_indexed() -> None:
    evidence = build_evidence(
        [
            _invocation("kev_check", {"cve_id": CVE, "in_catalog": True}),
            _invocation("exploit_check", None, outcome="failed"),
            _invocation("epss_score", None, outcome="no_return"),
        ],
    )
    assert [k.in_catalog for k in evidence.kev[CVE]] == [True]
    assert evidence.exploits == {}
    assert evidence.epss == {}
    assert evidence.unparsed == {}


def test_unparseable_success_is_kept_aside_not_dropped() -> None:
    evidence = build_evidence([_invocation("kev_check", "upstream unavailable")])
    assert evidence.kev == {}
    assert [inv.tool_name for inv in evidence.unparsed["kev_check"]] == ["kev_check"]
    # The queried id still counts as mentioned: the tool was asked about it.
    assert CVE in evidence.mentioned_cve_ids


def test_model_authored_args_count_as_mentions_only() -> None:
    evidence = build_evidence([_invocation("patch_lookup", None, args={"cve_id": CVE})])
    assert CVE in evidence.mentioned_cve_ids
    assert evidence.kev == {} and evidence.epss == {} and evidence.exploits == {}


def test_free_text_args_are_not_mentions() -> None:
    evidence = build_evidence(
        [
            _invocation("sbom_ingest", {}, args={"content": f"notes: {CVE}"}),
            _invocation("nmap_parse_xml", {}, args={"xml_content": f"<!-- {CVE} -->"}),
            _invocation("cve_semantic_search", [], args={"query": CVE}),
        ],
    )
    assert evidence.mentioned_cve_ids == set()


@pytest.mark.parametrize(
    "cve_id_arg",
    [[CVE], {"id": CVE}, f"see {CVE}", f"{CVE} CVE-2099-0001", f"{CVE}\n"],
    ids=["list", "nested", "substring", "two ids", "trailing newline"],
)
def test_a_cve_id_arg_is_a_mention_only_as_one_whole_id(cve_id_arg: object) -> None:
    evidence = build_evidence([_invocation("kev_check", {}, args={"cve_id": cve_id_arg})])
    assert evidence.mentioned_cve_ids == set()


def test_a_call_that_never_ran_is_no_evidence_at_all() -> None:
    skipped = _invocation("kev_check", None, outcome="no_return")
    evidence = build_evidence([skipped])
    assert evidence.mentioned_cve_ids == set()
    assert evidence.unparsed == {}


def _osv(*vulns: dict[str, object]) -> ToolInvocation:
    content = {
        "package": "log4j-core",
        "ecosystem": "Maven",
        "version": "2.14.1",
        "is_vulnerable": True,
        "vulnerabilities": list(vulns),
    }
    return _invocation("osv_lookup", content, args={"package_name": "log4j-core"})


def test_an_osv_string_that_only_contains_a_cve_id_proves_nothing() -> None:
    evidence = build_evidence(
        [
            _osv(
                {"id": f"MAL-{CVE}", "aliases": [f"see:{CVE}", f"{CVE}.disputed"]},
            ),
        ],
    )
    # The return parses: the ids are refused as proof, not set aside unread.
    assert evidence.unparsed == {}
    assert evidence.proven_cve_ids == set()
    assert evidence.mentioned_cve_ids == set()


def test_an_osv_id_or_alias_that_is_a_cve_id_proves_it() -> None:
    other = "CVE-2021-45046"
    evidence = build_evidence(
        [_osv({"id": CVE}, {"id": "GHSA-7rjr-3q55-vv33", "aliases": [other.lower()]})],
    )
    assert evidence.proven_cve_ids == {CVE, other}


def test_a_patch_lookup_return_proves_the_nvd_record_exists() -> None:
    evidence = build_evidence([_invocation("patch_lookup", {"cve_id": CVE, "has_fix": False})])
    assert evidence.proven_cve_ids == {CVE}


def test_an_answer_with_no_entry_is_a_mention_not_a_proof() -> None:
    evidence = build_evidence(
        [
            _invocation("kev_check", {"cve_id": CVE, "in_catalog": False}),
            _invocation("epss_score", {"cve_id": CVE, "status": "not_found"}),
        ],
    )
    assert CVE in evidence.mentioned_cve_ids
    assert evidence.proven_cve_ids == set()


def test_a_catalog_entry_proves_the_cve_exists() -> None:
    evidence = build_evidence([_invocation("kev_check", {"cve_id": CVE, "in_catalog": True})])
    assert evidence.proven_cve_ids == {CVE}


def _nvd_returns(vuln_status: str | None) -> list[ToolInvocation]:
    """A cve_lookup and a patch_lookup return for one NVD record."""
    status = {} if vuln_status is None else {"vuln_status": vuln_status}
    detail = {"cve_id": CVE, "description": "Withdrawn.", **status}
    return [
        _invocation("cve_lookup", detail),
        _invocation("patch_lookup", {"cve_id": CVE, "has_fix": False, **status}),
    ]


def test_a_rejected_nvd_record_is_a_mention_not_a_proof() -> None:
    """NVD keeps answering for a withdrawn id: the record is indexed, and it
    does not show that the CVE exists."""
    for returned in _nvd_returns("Rejected"):
        evidence = build_evidence([returned])
        assert evidence.proven_cve_ids == set(), returned.tool_name
        assert evidence.mentioned_cve_ids == {CVE}, returned.tool_name
        assert evidence.unparsed == {}
    assert [d.cve_id for d in build_evidence(_nvd_returns("Rejected")).cve_details[CVE]] == [CVE]


@pytest.mark.parametrize("vuln_status", ["Analyzed", "Modified", "Awaiting Analysis", None])
def test_an_nvd_record_of_any_other_status_proves_the_cve_exists(vuln_status: str | None) -> None:
    for returned in _nvd_returns(vuln_status):
        assert build_evidence([returned]).proven_cve_ids == {CVE}, returned.tool_name


def test_a_rejected_record_does_not_unprove_what_another_feed_proves() -> None:
    kev = _invocation("kev_check", {"cve_id": CVE, "in_catalog": True})
    assert build_evidence([*_nvd_returns("Rejected"), kev]).proven_cve_ids == {CVE}
