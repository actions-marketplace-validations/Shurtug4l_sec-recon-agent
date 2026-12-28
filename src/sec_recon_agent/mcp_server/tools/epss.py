"""FIRST EPSS (Exploit Prediction Scoring System) lookup.

EPSS is a daily-refreshed model that estimates the probability a CVE will
be exploited in the wild in the next 30 days. It complements CISA KEV:
- KEV answers "is this CVE known to be exploited right now?".
- EPSS answers "how likely is this CVE to be exploited soon?".

Together they let the agent recommend prioritization beyond raw CVSS,
which famously over-weights theoretical impact relative to real-world
exploitation likelihood.

The API is unauthenticated, low-rate. Queries are single-shot per CVE
(no bulk pre-fetch). A 4 MB response cap defends against a hostile
upstream; current per-CVE payload is < 1 KB.
"""

import re
from typing import Any

import httpx
import structlog

from sec_recon_agent.mcp_server.effects import declared_tool
from sec_recon_agent.mcp_server.errors import (
    EpssRequestError,
    MalformedEpssPayloadError,
)
from sec_recon_agent.mcp_server.models import ISO_DATE_PATTERN, CveIdStr, EpssScore, EpssStatus
from sec_recon_agent.mcp_server.security import number_in_range, whole_identifier
from sec_recon_agent.observability import get_tracer

log = structlog.get_logger()
_tracer = get_tracer()

EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_TRUSTED_HOST = "api.first.org"
EPSS_TIMEOUT_SECONDS = 15.0
EPSS_MAX_BYTES = 4 * 1024 * 1024

_ISO_DATE_RE = re.compile(ISO_DATE_PATTERN)


# Another CVE id, bounded in length: the one upstream string the mismatch log
# carries as is.
_CVE_SHAPE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")


def _coerce_score(value: Any) -> float | None:
    """EPSS payload encodes numbers as strings (e.g. '0.94521'). Be liberal
    about the encoding, not about the value: a number in [0, 1] or None."""
    return number_in_range(value, 0.0, 1.0)


def _loggable_id(value: object) -> str:
    """What a log line may say about the `cve` an entry returned: another CVE
    id as is, anything else by its type. Upstream text is never logged raw."""
    if isinstance(value, str):
        return value if _CVE_SHAPE_RE.fullmatch(value) else "<str, not a CVE id>"
    return f"<{type(value).__name__}>"


@declared_tool()
async def epss_score(cve_id: CveIdStr) -> EpssScore:
    """Fetch the EPSS exploit-prediction probability and percentile for a CVE.

    EPSS returns `probability` in [0, 1] (chance of exploitation in the
    next 30 days) and `percentile` in [0, 1] (rank relative to all scored
    CVEs). The `status` field disambiguates a null probability:
    NOT_FOUND when the CVE is genuinely absent from the dataset (very fresh
    CVEs, rejected CVEs), UPSTREAM_ERROR when the feed answered but the datum
    was unusable (CVE mismatch or unparseable score). Hard request failures
    (transport, HTTP 5xx, non-JSON) raise a typed EpssError instead.
    """
    with _tracer.start_as_current_span("tool.epss_score") as span:
        span.set_attribute("tool.name", "epss_score")
        span.set_attribute("cve.id", cve_id)
        log.info("epss_score_start", cve_id=cve_id)

        try:
            async with httpx.AsyncClient(timeout=EPSS_TIMEOUT_SECONDS) as client:
                resp = await client.get(
                    EPSS_API_URL,
                    params={"cve": cve_id},
                )
        except httpx.TransportError as exc:
            span.set_attribute("tool.success", False)
            span.record_exception(exc)
            raise EpssRequestError(f"Transport error querying EPSS: {exc}") from exc

        final_host = resp.url.host or ""
        if final_host != EPSS_TRUSTED_HOST:
            span.set_attribute("tool.success", False)
            raise EpssRequestError(
                f"EPSS request landed on unexpected host: {final_host}",
            )

        if resp.status_code != 200:
            span.set_attribute("tool.success", False)
            raise EpssRequestError(
                f"EPSS API returned HTTP {resp.status_code}",
            )

        # Defensive cap: api.first.org responses are tiny in practice, but
        # we still guard against a hostile upstream.
        if resp.content is not None and len(resp.content) > EPSS_MAX_BYTES:
            span.set_attribute("tool.success", False)
            raise EpssRequestError(
                f"EPSS response exceeded {EPSS_MAX_BYTES} byte limit",
            )

        try:
            payload: dict[str, Any] = resp.json()
        except ValueError as exc:
            span.set_attribute("tool.success", False)
            raise MalformedEpssPayloadError(f"EPSS response was not JSON: {exc}") from exc

        data = payload.get("data")
        if not isinstance(data, list):
            raise MalformedEpssPayloadError(
                "EPSS payload missing top-level 'data' list",
            )

        if not data:
            # Queried successfully; the CVE is genuinely absent from the dataset.
            result = EpssScore(cve_id=cve_id, status=EpssStatus.NOT_FOUND)
            span.set_attribute("tool.success", True)
            span.set_attribute("epss.status", EpssStatus.NOT_FOUND.value)
            span.set_attribute("epss.in_dataset", False)
            log.info("epss_score_done", cve_id=cve_id, status="not_found")
            return result

        entry = data[0]
        if not isinstance(entry, dict):
            raise MalformedEpssPayloadError(
                "EPSS data entry was not an object",
            )

        # Defensive: if the API returns a different CVE ID, we reached the feed
        # but the datum is not usable for the requested CVE. That is an upstream
        # data-quality problem, NOT "CVE absent from EPSS" -- flag it honestly so
        # the report's signal_coverage can mark EPSS as errored rather than clean.
        # An entry that names no CVE at all (missing, null, not a string) is
        # the same case: a FOUND status is read as proof that the asked id
        # exists, so only an entry carrying that id may yield one.
        returned_cve = entry.get("cve")
        if returned_cve != cve_id:
            log.warning("epss_cve_mismatch", requested=cve_id, returned=_loggable_id(returned_cve))
            span.set_attribute("tool.success", True)
            span.set_attribute("epss.status", EpssStatus.UPSTREAM_ERROR.value)
            return EpssScore(cve_id=cve_id, status=EpssStatus.UPSTREAM_ERROR)

        raw_probability = entry.get("epss")
        raw_percentile = entry.get("percentile")
        probability = _coerce_score(raw_probability)
        percentile = _coerce_score(raw_percentile)
        score_date = whole_identifier(entry.get("date"), _ISO_DATE_RE)

        # The dataset has an entry for this exact CVE. If the probability is
        # nonetheless unusable (unparseable or out of [0, 1]), the feed misbehaved
        # for a CVE it claims to know -- upstream_error, not not_found. The
        # same holds for a percentile that is present and unusable: the
        # percentile alone can make EPSS "high" (agent/ssvc.py), so read as
        # absent it would lower the verdict under a FOUND status. An absent
        # or null percentile is a score without a rank and stays FOUND.
        if probability is None or (raw_percentile is not None and percentile is None):
            span.set_attribute("tool.success", True)
            span.set_attribute("epss.status", EpssStatus.UPSTREAM_ERROR.value)
            log.warning(
                "epss_unusable_score",
                cve_id=cve_id,
                epss_type=type(raw_probability).__name__,
                percentile_type=type(raw_percentile).__name__,
            )
            return EpssScore(
                cve_id=cve_id,
                status=EpssStatus.UPSTREAM_ERROR,
                percentile=percentile,
                score_date=score_date,
            )

        result = EpssScore(
            cve_id=cve_id,
            status=EpssStatus.FOUND,
            probability=probability,
            percentile=percentile,
            score_date=score_date,
        )
        span.set_attribute("tool.success", True)
        span.set_attribute("epss.status", EpssStatus.FOUND.value)
        span.set_attribute("epss.in_dataset", True)
        span.set_attribute("epss.probability", probability)
        log.info(
            "epss_score_done",
            cve_id=cve_id,
            status="found",
            probability=probability,
            percentile=percentile,
        )
        return result
