"""Neutral per-vulnerability record consumed by the SARIF / OpenVEX cores.

Two producers exist: the LLM triage path (TriageReport -> records, adapters in
sarif.py / openvex.py keep their public signatures) and the deterministic SBOM
gate (GateReport -> records, adapter in gate/render.py). The renderers only
ever see this shape, so neither producer's report model leaks into the spec
logic and the gate is not constrained by TriageReport's 10-CVE cap or its
LLM-authored fields.

Phrasing shared by both triage adapters (the omitted-driver record, the
grounding note) lives here; the rest stays with the adapters (ssvc_note text,
reference label). The cores own the spec mechanics (fingerprints, level
mapping, security-severity, document @id).
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from sec_recon_agent.agent.references import nvd_url
from sec_recon_agent.agent.schema import (
    GROUNDING_SUBJECT_MAX,
    GroundingClaimStatus,
    GroundingStatus,
    Severity,
    TriageReport,
)

GroundingLabel = Literal["verified", "flagged", "unverified"]

# Claim outcomes that say the report contradicts or outruns the tools.
# UNVERIFIABLE is not one: the evidence exists, it just could not be parsed.
_FLAGGING = frozenset({GroundingClaimStatus.UNBACKED, GroundingClaimStatus.MISMATCH})
# Fields named in one note; the counts in the report stay complete.
_NOTE_FIELDS = 5
_CAPPED_NOTE = (
    "Identity verified; the grounding findings were truncated, "
    "so a signal flag on this CVE may be missing."
)


@dataclass(frozen=True)
class VulnRecord:
    """One vulnerability occurrence to render.

    `rule_id` is the advisory identifier (CVE-* or an OSV-native id such as
    GHSA-*). `severity` is None when no source provided one (the gate, or a
    driving CVE the report left out); the SARIF core then falls back to
    level=warning
    and omits security-severity. `products` and `fingerprint_extra` only vary
    on the gate path: per-occurrence product purls for OpenVEX statements and
    the component discriminator that keeps two components sharing a CVE from
    collapsing into one GitHub alert.
    """

    rule_id: str
    summary: str
    severity: Severity | None
    cvss_score: float | None
    url: str
    action: str
    in_kev: bool
    kev_due_date: str | None
    known_ransomware: bool | None
    exploit_public: bool
    epss_probability: float | None
    epss_percentile: float | None
    ssvc_note: str | None = None
    reference_label: str = "NVD reference"
    products: tuple[str, ...] = ()
    fingerprint_extra: str = ""
    extra_properties: Mapping[str, Any] = field(default_factory=dict)
    vex_status: Literal["affected", "under_investigation"] = "affected"
    grounding_note: str | None = None


@dataclass(frozen=True)
class CveGrounding:
    """How far the grounding stamp backs one CVE of the report.

    `label` is `verified` when the stamp ran, backs the CVE's identity and
    lists no flag on its claims, `flagged` when it found one unbacked or
    contradicted by a tool return, `unverified` when nothing checked it: no
    stamp, a stamp that could not run, an id that surfaced only in unparseable
    tool output, or a stamp of any status whose findings hit their cap and
    either list none of this CVE's, where its finding may be the one cut off,
    or cannot be told apart from another id's (an id of
    `GROUNDING_SUBJECT_MAX` characters or more can share its cut subject).

    `note` is None for `verified` on a stamp that lists every finding. On a
    capped stamp `verified` covers the identity and the listed findings only,
    and its note says a signal flag on this CVE may be missing.

    `asserted` is what OpenVEX may say: `affected` needs the CVE's identity
    backed, so any finding on its `cve_id` withholds it, an unverifiable one
    included and whatever the other findings say. Identity means the CVE
    exists, not that it applies to the product the statement names: that
    binding is the report's. A flag on a signal field (KEV, EPSS, CVSS, exploit, ransomware)
    leaves it asserted with the note attached, because the statement carries
    none of those fields, and stripping it would let injected tool text that
    provokes one wrong field weaken a real CVE's statement.
    """

    label: GroundingLabel
    note: str | None
    asserted: bool


def cve_grounding(report: TriageReport, cve_id: str) -> CveGrounding:
    """Read the report's grounding stamp for one CVE (see CveGrounding)."""
    grounding = report.grounding
    if grounding is None:
        return CveGrounding(
            "unverified", "Not verified: the report carries no grounding assessment.", False
        )
    if grounding.status is GroundingStatus.NOT_EVALUATED:
        return CveGrounding(
            "unverified", "Not verified: grounding could not run on this report.", False
        )
    # An id as long as the subject cap, or longer, can share its subject with
    # another id of the report, so the listed findings may be the other's. On
    # a capped stamp, where this id's own cve_id finding may be the one cut,
    # nothing tells the two apart: nothing listed is read as this id's, flags
    # included. Shorter ids are their own subject.
    if grounding.truncated and len(cve_id) >= GROUNDING_SUBJECT_MAX:
        return CveGrounding(
            "unverified",
            "Not verified: the grounding findings were truncated and an id this long"
            " can share them with another.",
            False,
        )
    # The verifier cuts subjects to the cap; compare on the same prefix.
    wanted = cve_id.upper()[:GROUNDING_SUBJECT_MAX]
    on_cve = [claim for claim in grounding.findings if claim.subject.upper() == wanted]
    flags = [claim for claim in on_cve if claim.status in _FLAGGING]
    # Any finding on the id itself withholds the assertion, whatever else was
    # found: the verifier records `supported` claims in no finding.
    on_identity = [claim for claim in on_cve if claim.field == "cve_id"]
    # The id surfaced only in a tool return that would not parse: nothing
    # backs it, and that content is not evidence (fenced or upstream prose).
    unreadable = any(claim.status is GroundingClaimStatus.UNVERIFIABLE for claim in on_identity)
    if flags:
        # A report that repeats a CVE repeats its findings; name each once.
        named = list(dict.fromkeys(f"{claim.field} {claim.status.value}" for claim in flags))
        shown = ", ".join(named[:_NOTE_FIELDS])
        more = f" (+{len(named) - _NOTE_FIELDS} more)" if len(named) > _NOTE_FIELDS else ""
        note = f"Grounding flagged this CVE: {shown}{more}."
        if unreadable:
            note += " Its id is not verified: grounding could not read the tool output naming it."
        return CveGrounding("flagged", note, not on_identity)
    if unreadable:
        return CveGrounding(
            "unverified",
            "Not verified: grounding could not read the tool output naming this CVE.",
            False,
        )
    # Past the cap, a CVE with nothing listed may have had its findings cut,
    # whatever the status: a stamp full of unverifiable findings stays
    # grounded. A CVE with a listed finding is read from it, here and in the
    # flags branch above. That relies on the verifier's order, pinned in
    # tests/agent/test_grounding.py: a CVE's cve_id finding is emitted before
    # its signal findings and the cap cuts from the end, so the identity
    # finding, had there been one, would be listed too.
    if grounding.truncated and not on_cve:
        return CveGrounding(
            "unverified", "Not verified: the grounding findings were truncated.", False
        )
    if grounding.truncated:
        # Identity is backed; a signal flag of this CVE may sit past the cap.
        return CveGrounding("verified", _CAPPED_NOTE, True)
    return CveGrounding("verified", None, True)


def omitted_driver_record(
    report: TriageReport, products: tuple[str, ...] = ()
) -> VulnRecord | None:
    """A record for the CVE driving the verdict when the report does not list it.

    Without one the verdict stays in a property bag: consumers read results and
    statements, and those would say nothing, or only speak of quieter CVEs.
    What the stamp knows is the id and the rationale, so the signal fields stay
    None instead of reading as negatives, and OpenVEX says under_investigation:
    `affected` is an assertion this run never made about this product.
    """
    ssvc = report.ssvc
    if ssvc is None or ssvc.driving_cve is None:
        return None
    if any(cve.cve_id == ssvc.driving_cve for cve in report.cves):
        return None
    # Never `verified`: the report did not assess this CVE. Grounding records
    # the omission as a `cves` mismatch on its id, so it usually reads flagged.
    flagged = cve_grounding(report, ssvc.driving_cve).label == "flagged"
    return VulnRecord(
        rule_id=ssvc.driving_cve,
        summary="Flagged by the tools during triage, missing from the report.",
        severity=None,
        cvss_score=None,
        url=nvd_url(ssvc.driving_cve),
        action="Triage this CVE: the report did not assess it.",
        in_kev=False,
        kev_due_date=None,
        known_ransomware=None,
        exploit_public=False,
        epss_probability=None,
        epss_percentile=None,
        ssvc_note=f"SSVC {ssvc.decision}: {ssvc.rationale}",
        products=products,
        extra_properties={
            "in_kev_catalog": None,
            "exploits_public": None,
            "in_report": False,
            "grounding": "flagged" if flagged else "unverified",
        },
        vex_status="under_investigation",
    )
