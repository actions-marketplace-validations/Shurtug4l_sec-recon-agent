"""OpenVEX v0.2.0 renderer.

Core (`render_openvex`) is a pure function over neutral VulnRecord rows;
`to_openvex` is the TriageReport adapter and keeps the public signature it
had before the SBOM gate landed. The document `@id`
follows the reference-tooling convention
(`https://openvex.dev/docs/public/vex-<sha256>` over the canonicalized
content), so identical inputs produce an identical document, `@id` included.

Product identity is never fabricated. A standalone OpenVEX statement
without products is invalid, and the triage report does not carry the
queried package's identity - so the triage caller must supply the purl(s)
of the triaged product. The SBOM gate derives them mechanically from the
SBOM and binds each statement to the affected component's own purl. A
bare-CVE triage has no trustworthy product identity: the export refuses
with a typed error instead of guessing one.

Status posture: two statuses are emitted. A vulnerability is "affected",
with the producer's remediation text as the action_statement (the spec
prose makes it mandatory for that status), only when its producer backs it:
the SBOM gate matched it from the feeds, and a triage CVE has its identity
backed by the grounding stamp (a flag on a signal field rides along in
status_notes, and so does the note that a stamp whose findings hit their cap
may hide one). Everything else is "under_investigation" with no
action_statement and the reason in status_notes: a triage CVE whose id
grounding found unbacked or could not read, one no stamp checked, one with
no finding listed on a stamp whose findings hit their cap, one whose id is
long enough to share its cut subject with another on such a stamp, and the
verdict's driving CVE when the report left it out. The status never derives
from the LLM's confidence field, and "not_affected" reachability analysis is
out of scope.

What is deterministic on the triage path, and what is not: the status
follows the grounding stamp and the product comes from the caller, but which
CVEs a report lists against that product is the model's choice. A backed
identity proves the CVE exists, not that it applies to the product named.
"""

import hashlib
import json
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sec_recon_agent.agent.references import nvd_url
from sec_recon_agent.agent.schema import TriageReport
from sec_recon_agent.export.records import VulnRecord, cve_grounding, omitted_driver_record

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
DEFAULT_AUTHOR = "https://github.com/Shurtug4l/sec-recon-agent"

_ID_NAMESPACE = "https://openvex.dev/docs/public/vex-"


class ProductIdentityError(ValueError):
    """OpenVEX export needs at least one purl identifying the affected product."""


def _validated_purls(products: Sequence[str]) -> list[str]:
    purls = [p.strip() for p in products]
    if not purls or any(not p for p in purls):
        raise ProductIdentityError(
            "OpenVEX statements require at least one product purl; a bare-CVE "
            "triage has no trustworthy product identity to attest about"
        )
    malformed = [p for p in purls if not p.startswith("pkg:")]
    if malformed:
        raise ProductIdentityError(
            f"product identifiers must be purls (pkg:<type>/...): {malformed}"
        )
    return purls


def render_openvex(
    records: Sequence[VulnRecord],
    *,
    timestamp: datetime,
    author: str = DEFAULT_AUTHOR,
    doc_version: int = 1,
) -> dict[str, Any]:
    """Render neutral records as a standalone OpenVEX v0.2.0 document.

    One statement per record, "affected" unless the record says otherwise,
    bound to that record's product purl(s); producers own deduplication.
    `timestamp` must be timezone-aware and is the only non-content input that
    varies the document `@id`.
    """
    if timestamp.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")

    statements: list[dict[str, Any]] = []
    for record in records:
        purls = _validated_purls(record.products)
        statement: dict[str, Any] = {
            "vulnerability": {
                "@id": record.url,
                "name": record.rule_id,
                "description": record.summary,
            },
            "products": [{"@id": p, "identifiers": {"purl": p}} for p in purls],
            "status": record.vex_status,
        }
        if record.vex_status == "affected":
            statement["action_statement"] = record.action
        notes = [n for n in (record.grounding_note, record.ssvc_note) if n is not None]
        if notes:
            statement["status_notes"] = " ".join(notes)
        statements.append(statement)

    body: dict[str, Any] = {
        "@context": OPENVEX_CONTEXT,
        "author": author,
        "timestamp": timestamp.isoformat(),
        "version": doc_version,
        "statements": statements,
    }
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {"@id": f"{_ID_NAMESPACE}{digest}", **body}


def to_openvex(
    report: TriageReport,
    *,
    products: Sequence[str],
    timestamp: datetime,
    author: str = DEFAULT_AUTHOR,
    doc_version: int = 1,
) -> dict[str, Any]:
    """Render the report as a standalone OpenVEX v0.2.0 document.

    TriageReport adapter over render_openvex: one statement per distinct CVE,
    all bound to the supplied product purl(s), "affected" when grounding
    backs the CVE's identity and "under_investigation" otherwise, plus one
    "under_investigation" statement when the verdict rests on a CVE the report
    left out.
    """
    purls = tuple(_validated_purls(products))
    ssvc_note: str | None = None
    if report.ssvc is not None:
        ssvc_note = f"SSVC {report.ssvc.decision}: {report.ssvc.rationale}"

    records: list[VulnRecord] = []
    seen: set[str] = set()
    for cve in report.cves:
        if cve.cve_id in seen:
            continue
        seen.add(cve.cve_id)
        grounding = cve_grounding(report, cve.cve_id)
        records.append(
            VulnRecord(
                rule_id=cve.cve_id,
                summary=cve.summary,
                severity=cve.severity,
                cvss_score=cve.cvss_v3_score,
                url=nvd_url(cve.cve_id),
                action=report.recommended_action,
                in_kev=cve.in_kev_catalog,
                kev_due_date=cve.kev_due_date,
                known_ransomware=cve.known_ransomware_use,
                exploit_public=cve.exploits_public,
                epss_probability=cve.epss_probability,
                epss_percentile=cve.epss_percentile,
                ssvc_note=ssvc_note,
                products=purls,
                vex_status="affected" if grounding.asserted else "under_investigation",
                grounding_note=grounding.note,
            )
        )
    driver = omitted_driver_record(report, purls)
    if driver is not None:
        records.append(driver)
    return render_openvex(records, timestamp=timestamp, author=author, doc_version=doc_version)
