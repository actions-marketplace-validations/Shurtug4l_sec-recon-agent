"""Deterministic post-run verification of the report's tool-derived claims.

`verify_grounding` compares every checkable factual claim in a TriageReport
(CVSS score, KEV membership, EPSS values, exploit flags, ATT&CK technique
ids) against the tool returns captured from the run's message history, and
produces a GroundingAssessment the API stamps onto the report (same
server-side authority pattern as agent/ssvc.py).

Claim policy, designed not to accuse falsely on signal fields; identity is
the one claim that fails toward caution:
- Only positive / non-default claims can be UNBACKED. A CVE left at
  `in_kev_catalog=False` with no kev_check call is the honest default, not a
  fabrication; `in_kev_catalog=True` with no supporting kev_check return is.
- Listing a CVE claims it exists, and only a return that proves it backs the
  claim: an NVD record that is not Rejected (cve_lookup, patch_lookup), an
  OSV id or alias, a search candidate, a KEV entry, an EPSS score. An id a
  tool was merely asked about, or one sitting in raw SBOM, Nmap or query
  text, is not backed. So a real CVE none of those returns covered (NVD
  down, not in KEV, no EPSS score yet) reads UNBACKED: exports assert on
  this claim, and a wrong `affected` costs more than a withheld one.
- MISMATCH fires in both directions once evidence exists: downplaying a
  tool-confirmed signal contradicts the trajectory just as much as inflating.
- Leaving a CVE out is a claim too, once the tools flagged it Attend or higher
  (agent/ssvc.py::omitted_cves): a report that drops it contradicts the
  trajectory. Softer signals are an editorial choice, and a full report that
  kept CVEs at least as urgent had no room for it.
- Only STRUCTURED tool fields count as evidence. Fenced free text is
  untrusted upstream prose, never proof. When a successful return could not
  be parsed back into its typed model, affected claims degrade to
  UNVERIFIABLE instead of UNBACKED.

This module is pure and imports nothing from pydantic-ai: it consumes the
ToolInvocation records produced by agent/trajectory.py, indexed once by
agent/evidence.py (the same index the SSVC authority reads its signals from,
so the two server-side stamps can never disagree about what the tools said).
"""

from collections.abc import Sequence

from sec_recon_agent.agent.evidence import Evidence, build_evidence, mentions_cve
from sec_recon_agent.agent.schema import (
    GROUNDING_SUBJECT_MAX,
    CVEReference,
    GroundingAssessment,
    GroundingClaim,
    GroundingClaimStatus,
    GroundingStatus,
    SsvcDecision,
    TriageReport,
)
from sec_recon_agent.agent.ssvc import (
    decide_for_signals,
    decision_rank,
    omitted_cves,
    signals_from_evidence,
)
from sec_recon_agent.agent.trajectory import ToolInvocation
from sec_recon_agent.mcp_server.models import EpssStatus

# CVSS scores are reported to one decimal; EPSS models round to a few. Small
# absolute tolerances absorb representation noise without hiding real drift.
CVSS_SCORE_TOLERANCE = 0.05
EPSS_TOLERANCE = 0.01
MAX_FINDINGS = 40
# The most CVEs a report can hold: past it, leaving one out is not a choice.
REPORT_CVE_CAP: int = TriageReport.model_json_schema()["properties"]["cves"]["maxItems"]


class _Collector:
    """Accumulates claim outcomes in deterministic order."""

    def __init__(self) -> None:
        self.checked = 0
        self.counts: dict[GroundingClaimStatus, int] = dict.fromkeys(GroundingClaimStatus, 0)
        self.findings: list[GroundingClaim] = []

    def record(
        self,
        subject: str,
        claim_field: str,
        status: GroundingClaimStatus,
        detail: str | None = None,
    ) -> None:
        self.checked += 1
        self.counts[status] += 1
        if status is not GroundingClaimStatus.SUPPORTED:
            self.findings.append(
                GroundingClaim(
                    subject=subject[:GROUNDING_SUBJECT_MAX],
                    field=claim_field[:40],
                    status=status,
                    detail=detail[:200] if detail else None,
                ),
            )

    def assessment(self) -> GroundingAssessment:
        suspect = (
            self.counts[GroundingClaimStatus.UNBACKED] + self.counts[GroundingClaimStatus.MISMATCH]
        )
        return GroundingAssessment(
            status=GroundingStatus.SUSPECT if suspect else GroundingStatus.GROUNDED,
            claims_checked=self.checked,
            supported=self.counts[GroundingClaimStatus.SUPPORTED],
            unbacked=self.counts[GroundingClaimStatus.UNBACKED],
            mismatched=self.counts[GroundingClaimStatus.MISMATCH],
            unverifiable=self.counts[GroundingClaimStatus.UNVERIFIABLE],
            findings=self.findings[:MAX_FINDINGS],
            truncated=len(self.findings) > MAX_FINDINGS,
        )


def _absence_status(
    evidence: Evidence,
    tool: str,
    cve_id: str,
) -> GroundingClaimStatus:
    """UNVERIFIABLE when an unparseable success from `tool` mentions the CVE
    (evidence may exist, we just cannot read it); UNBACKED otherwise."""
    for invocation in evidence.unparsed.get(tool, []):
        if mentions_cve(invocation, cve_id):
            return GroundingClaimStatus.UNVERIFIABLE
    return GroundingClaimStatus.UNBACKED


def _check_omissions(collector: _Collector, evidence: Evidence, report: TriageReport) -> None:
    """Record each CVE the tools flagged that the report had room for and dropped.

    Room is counted in distinct CVE ids: a list padded with repeats of one CVE
    is not full, so it cannot excuse leaving another out. Each distinct id
    ranks at its most urgent reading, as several tool returns do in ssvc.py.
    """
    ranks: dict[str, int] = {}
    for cve in report.cves:
        cve_id = cve.cve_id.upper()
        rank = decision_rank(decide_for_signals(signals_from_evidence(cve, evidence).signals)[0])
        ranks[cve_id] = max(rank, ranks.get(cve_id, rank))
    full = len(ranks) >= REPORT_CVE_CAP
    least_urgent = min(ranks.values(), default=-1)
    for omitted in omitted_cves(ranks, evidence):
        rank = decision_rank(omitted.decision)
        if rank < decision_rank(SsvcDecision.ATTEND) or (full and least_urgent >= rank):
            continue
        collector.record(
            omitted.cve_id,
            "cves",
            GroundingClaimStatus.MISMATCH,
            f"tools decide {omitted.decision.value} ({omitted.rule}), the report leaves it out",
        )


def verify_grounding(
    report: TriageReport,
    invocations: Sequence[ToolInvocation] | None,
) -> GroundingAssessment:
    """Verify the report's tool-derived claims against the captured trajectory.

    `invocations=None` means the message history was unavailable: the outcome
    is NOT_EVALUATED (an honest skip). An empty list is a real trajectory in
    which no tool was called, so positive claims cannot be backed.
    """
    if invocations is None:
        return GroundingAssessment(status=GroundingStatus.NOT_EVALUATED)

    evidence = build_evidence(invocations)
    collector = _Collector()

    for cve in report.cves:
        _check_cve(collector, evidence, cve)

    _check_omissions(collector, evidence, report)

    for technique in report.attack_techniques:
        if technique.id in evidence.attack_ids:
            collector.record(technique.id, "attack_technique", GroundingClaimStatus.SUPPORTED)
        elif evidence.unparsed.get("attack_mapping"):
            collector.record(
                technique.id,
                "attack_technique",
                GroundingClaimStatus.UNVERIFIABLE,
                "attack_mapping returned unparseable content",
            )
        else:
            collector.record(
                technique.id,
                "attack_technique",
                GroundingClaimStatus.UNBACKED,
                "no attack_mapping return carries this technique",
            )

    return collector.assessment()


def _check_cve(collector: _Collector, evidence: Evidence, cve: CVEReference) -> None:
    cve_id = cve.cve_id.upper()

    # Identity first, and only a return that proves the CVE exists backs it:
    # kev_check and epss_score answer for any id, so being asked about one is
    # not proof. Exports assert `affected` on this claim.
    if cve_id in evidence.proven_cve_ids:
        collector.record(cve_id, "cve_id", GroundingClaimStatus.SUPPORTED)
    else:
        asked = cve_id in evidence.mentioned_cve_ids
        status = GroundingClaimStatus.UNBACKED
        for unparsed in evidence.unparsed.values():
            if any(mentions_cve(inv, cve_id) for inv in unparsed):
                status = GroundingClaimStatus.UNVERIFIABLE
                break
        collector.record(
            cve_id,
            "cve_id",
            status,
            "no tool return proves this CVE exists"
            if asked
            else "no tool was asked about this id and no structured tool return names it",
        )
        if not asked:
            # The strongest fabrication signal. One finding, no per-field pile-on.
            return

    _check_cvss(collector, evidence, cve_id, cve.cvss_v3_score)
    _check_exploit_signal(collector, evidence, cve_id, cve.exploits_public)
    _check_bool_signal(
        collector,
        cve_id,
        "in_kev_catalog",
        cve.in_kev_catalog,
        [k.in_catalog for k in evidence.kev.get(cve_id, [])],
        evidence,
        tool="kev_check",
    )
    _check_kev_due_date(collector, evidence, cve_id, cve.kev_due_date)
    _check_ransomware(collector, evidence, cve_id, cve.known_ransomware_use)
    _check_epss(collector, evidence, cve_id, "epss_probability", cve.epss_probability)
    _check_epss(collector, evidence, cve_id, "epss_percentile", cve.epss_percentile)


def _check_cvss(
    collector: _Collector,
    evidence: Evidence,
    cve_id: str,
    claimed: float | None,
) -> None:
    if claimed is None:
        return
    scores = [
        d.cvss_v3_score for d in evidence.cve_details.get(cve_id, []) if d.cvss_v3_score is not None
    ]
    if any(abs(score - claimed) <= CVSS_SCORE_TOLERANCE for score in scores):
        collector.record(cve_id, "cvss_v3_score", GroundingClaimStatus.SUPPORTED)
    elif scores:
        collector.record(
            cve_id,
            "cvss_v3_score",
            GroundingClaimStatus.MISMATCH,
            f"cve_lookup returned {scores[-1]}, report claims {claimed}",
        )
    else:
        collector.record(
            cve_id,
            "cvss_v3_score",
            _absence_status(evidence, "cve_lookup", cve_id),
            "no cve_lookup return carries a CVSS score for this CVE",
        )


def _check_exploit_signal(
    collector: _Collector,
    evidence: Evidence,
    cve_id: str,
    claimed: bool,
) -> None:
    """exploits_public, with the per-source statuses honoured.

    A return whose sources all answered is evidence either way. A return with
    a source in ERROR and nothing accepted is inconclusive: it cannot back a
    positive claim, and it must not be read as contradicting one either, so
    a positive claim over such returns degrades to UNVERIFIABLE.
    """
    entries = evidence.exploits.get(cve_id, [])
    observed = [
        e.has_public_exploit for e in entries if e.has_public_exploit or e.arms_conclusive()
    ]
    if not observed and claimed and entries:
        collector.record(
            cve_id,
            "exploits_public",
            GroundingClaimStatus.UNVERIFIABLE,
            "exploit_check could not conclude: a source was in error",
        )
        return
    _check_bool_signal(
        collector,
        cve_id,
        "exploits_public",
        claimed,
        observed,
        evidence,
        tool="exploit_check",
    )


def _check_bool_signal(
    collector: _Collector,
    cve_id: str,
    claim_field: str,
    claimed: bool,
    observed: list[bool],
    evidence: Evidence,
    *,
    tool: str,
) -> None:
    """Shared policy for exploits_public / in_kev_catalog.

    A True claim always needs backing; a False claim is only judged when
    evidence exists (False is the schema default, not an assertion).
    """
    if observed:
        if claimed in observed:
            collector.record(cve_id, claim_field, GroundingClaimStatus.SUPPORTED)
        else:
            collector.record(
                cve_id,
                claim_field,
                GroundingClaimStatus.MISMATCH,
                f"{tool} returned {observed[-1]}, report claims {claimed}",
            )
    elif claimed:
        collector.record(
            cve_id,
            claim_field,
            _absence_status(evidence, tool, cve_id),
            f"no {tool} return backs this claim",
        )


def _check_kev_due_date(
    collector: _Collector,
    evidence: Evidence,
    cve_id: str,
    claimed: str | None,
) -> None:
    if claimed is None:
        return
    in_catalog_entries = [k for k in evidence.kev.get(cve_id, []) if k.in_catalog]
    observed = [k.due_date.strip() for k in in_catalog_entries if k.due_date]
    if claimed.strip() in observed:
        collector.record(cve_id, "kev_due_date", GroundingClaimStatus.SUPPORTED)
    elif in_catalog_entries:
        collector.record(
            cve_id,
            "kev_due_date",
            GroundingClaimStatus.MISMATCH,
            f"kev_check due_date is {observed[-1] if observed else None}, report claims {claimed}",
        )
    else:
        collector.record(
            cve_id,
            "kev_due_date",
            _absence_status(evidence, "kev_check", cve_id),
            "no kev_check return places this CVE in the catalog",
        )


def _check_ransomware(
    collector: _Collector,
    evidence: Evidence,
    cve_id: str,
    claimed: bool | None,
) -> None:
    if claimed is None:
        return
    observed = [
        k.known_ransomware_use
        for k in evidence.kev.get(cve_id, [])
        if k.known_ransomware_use is not None
    ]
    if observed:
        if claimed in observed:
            collector.record(cve_id, "known_ransomware_use", GroundingClaimStatus.SUPPORTED)
        else:
            collector.record(
                cve_id,
                "known_ransomware_use",
                GroundingClaimStatus.MISMATCH,
                f"kev_check returned {observed[-1]}, report claims {claimed}",
            )
    elif claimed:
        # KEV not providing the flag is absence of backing, not contradiction.
        collector.record(
            cve_id,
            "known_ransomware_use",
            _absence_status(evidence, "kev_check", cve_id),
            "no kev_check return carries a ransomware flag for this CVE",
        )


def _check_epss(
    collector: _Collector,
    evidence: Evidence,
    cve_id: str,
    claim_field: str,
    claimed: float | None,
) -> None:
    if claimed is None:
        return
    attr = "probability" if claim_field == "epss_probability" else "percentile"
    observed = [
        value
        for e in evidence.epss.get(cve_id, [])
        if e.status is EpssStatus.FOUND and (value := getattr(e, attr)) is not None
    ]
    if any(abs(value - claimed) <= EPSS_TOLERANCE for value in observed):
        collector.record(cve_id, claim_field, GroundingClaimStatus.SUPPORTED)
    elif observed:
        collector.record(
            cve_id,
            claim_field,
            GroundingClaimStatus.MISMATCH,
            f"epss_score returned {observed[-1]}, report claims {claimed}",
        )
    else:
        collector.record(
            cve_id,
            claim_field,
            _absence_status(evidence, "epss_score", cve_id),
            "no found-status epss_score return backs this value",
        )
