"""NVD CVE lookup tool. Returns a typed CVEDetail for a given CVE ID."""

import re
from typing import Any, get_args

import httpx
import structlog

from sec_recon_agent.mcp_server.effects import declared_tool
from sec_recon_agent.mcp_server.errors import MalformedNvdPayloadError
from sec_recon_agent.mcp_server.models import (
    CVE_CWE_IDS_MAX,
    CVE_DESCRIPTION_CHARS,
    CWE_ID_PATTERN,
    NVD_TIMESTAMP_PATTERN,
    CVEDetail,
    CveIdStr,
    CvssV3Severity,
)
from sec_recon_agent.mcp_server.nvd_client import (
    HTTP_TIMEOUT_SECONDS,
    NVD_BASE_URL,
    extract_cpes,
    extract_references,
    extract_vuln_status,
    nvd_get,
    parse_cve_envelope,
)
from sec_recon_agent.mcp_server.security import (
    fence_untrusted,
    number_in_range,
    whole_identifier,
)
from sec_recon_agent.observability import get_tracer

log = structlog.get_logger()
_tracer = get_tracer()

# Re-exported for tests that previously imported NVD_BASE_URL from this module.
__all__ = ["NVD_BASE_URL", "cve_lookup"]

_CWE_ID_RE = re.compile(CWE_ID_PATTERN)
_TIMESTAMP_RE = re.compile(NVD_TIMESTAMP_PATTERN)
_CVSS_V3_SEVERITIES: dict[str, CvssV3Severity] = {
    token: token for token in get_args(CvssV3Severity)
}


def _extract_english_description(cve: dict[str, Any]) -> str:
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            value = desc.get("value", "")
            return str(value)
    return ""


def _extract_cvss_v3(
    cve: dict[str, Any], cve_id: str
) -> tuple[float | None, CvssV3Severity | None]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData", {})
            raw_score = data.get("baseScore")
            score = number_in_range(raw_score, 0.0, 10.0)
            # The score is a verdict input: read as "no score", a present
            # value that is not a number in [0, 10] would take a High or
            # Critical CVE out of Track* without a trace. It fails typed,
            # and the message carries nothing from the payload.
            if raw_score is not None and score is None:
                raise MalformedNvdPayloadError(
                    f"NVD record for {cve_id} carries an unusable CVSS v3 base score"
                )
            severity = data.get("baseSeverity")
            # A CVSS v3 severity token or nothing: the field reaches the
            # model unfenced, so an unexpected upstream string is dropped.
            return (
                score,
                _CVSS_V3_SEVERITIES.get(severity) if isinstance(severity, str) else None,
            )
    return None, None


def _extract_cwe_ids(cve: dict[str, Any]) -> list[str]:
    # Whole-string CWE-N only: NVD's own placeholders (NVD-CWE-Other,
    # NVD-CWE-noinfo) and anything with trailing text are dropped, so the
    # field cannot carry prose to the model.
    cwe_ids: list[str] = []
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            if desc.get("lang") == "en":
                value = desc.get("value", "")
                if isinstance(value, str) and _CWE_ID_RE.fullmatch(value) and value not in cwe_ids:
                    cwe_ids.append(value)
    return cwe_ids[:CVE_CWE_IDS_MAX]


def _parse_cve_payload(cve_id: str, payload: dict[str, Any]) -> CVEDetail:
    cve = parse_cve_envelope(payload, cve_id)
    score, severity = _extract_cvss_v3(cve, cve_id)
    description = _extract_english_description(cve)
    return CVEDetail(
        cve_id=cve_id,
        description=fence_untrusted(description, max_chars=CVE_DESCRIPTION_CHARS) or "",
        cvss_v3_score=score,
        cvss_v3_severity=severity,
        vuln_status=extract_vuln_status(cve),
        published=whole_identifier(cve.get("published"), _TIMESTAMP_RE),
        last_modified=whole_identifier(cve.get("lastModified"), _TIMESTAMP_RE),
        cwe_ids=_extract_cwe_ids(cve),
        affected_cpes=extract_cpes(cve),
        references=extract_references(cve),
    )


@declared_tool()
async def cve_lookup(cve_id: CveIdStr) -> CVEDetail:
    """Fetch the full CVE record from NVD.

    Returns a typed CVEDetail with CVSS v3, CWE IDs, affected CPEs, and references.
    Raises CveNotFoundError if NVD returns no record for the given ID.

    The `references` field of the result contains UNTRUSTED vendor URLs:
    do not auto-fetch them server-side. They are an analyst audit trail.
    """
    with _tracer.start_as_current_span("tool.cve_lookup") as span:
        # cve.id is a structured identifier and safe to record. The full
        # description is NOT recorded (it contains untrusted vendor text).
        span.set_attribute("tool.name", "cve_lookup")
        span.set_attribute("cve.id", cve_id)
        log.info("cve_lookup_start", cve_id=cve_id)
        try:
            async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_SECONDS) as client:
                payload = await nvd_get(client, params={"cveId": cve_id})
            detail = _parse_cve_payload(cve_id, payload)
        except Exception as exc:
            span.set_attribute("tool.success", False)
            span.record_exception(exc)
            raise
        span.set_attribute("tool.success", True)
        span.set_attribute("cve.cvss_v3_score", detail.cvss_v3_score or 0.0)
        span.set_attribute("cve.cpes_count", len(detail.affected_cpes))
        log.info(
            "cve_lookup_done",
            cve_id=detail.cve_id,
            cvss=detail.cvss_v3_score,
            severity=detail.cvss_v3_severity,
            cpes=len(detail.affected_cpes),
        )
        return detail
