"""Patch availability lookup.

Extracts fixed-version information directly from the NVD CVE 2.0 record
without introducing a new external dependency. NVD encodes the affected
range as a list of `cpeMatch` entries with optional `versionEndExcluding`
(the smallest version where the fix landed) and `versionEndIncluding`
(the largest version still affected). This tool projects that onto a
typed `PatchAvailability` shape so the agent can answer "is a fix out
yet, and which version do I move to".

Why not OSV.dev: OSV indexes by its own IDs and by package, not by raw
CVE; bridging requires a separate `vulns?q=` query path that landed
relatively late in the OSV API surface. NVD already covers the common
case where the vendor published a fixed version, and the agent already
hits NVD via the shared rate-limited client, so we stay on one source.
"""

import re
from typing import Any

import httpx
import structlog

from sec_recon_agent.mcp_server.effects import declared_tool
from sec_recon_agent.mcp_server.models import (
    FEED_VERSION_CHARS,
    FEED_VERSION_PATTERN,
    CveIdStr,
    PatchAvailability,
    PatchEntry,
)
from sec_recon_agent.mcp_server.nvd_client import (
    HTTP_TIMEOUT_SECONDS,
    extract_references,
    extract_vuln_status,
    iter_cpe_matches,
    nvd_get,
    parse_cve_envelope,
    whole_cpe,
)
from sec_recon_agent.mcp_server.security import whole_identifier
from sec_recon_agent.observability import get_tracer

log = structlog.get_logger()
_tracer = get_tracer()

MAX_PATCH_ENTRIES_RETURNED = 50

_VERSION_RE = re.compile(FEED_VERSION_PATTERN)


def _version(value: object) -> str | None:
    return whole_identifier(value, _VERSION_RE, FEED_VERSION_CHARS)


def _extract_patch_entries(cve: dict[str, Any], cve_id: str) -> tuple[list[PatchEntry], int]:
    """Walk NVD configurations -> nodes -> cpeMatch and emit one
    PatchEntry per match that carries an end-excluding version.

    `versionEndExcluding` is the small-print fix marker in NVD:
    "affected: < X". So `X` is the smallest fixed version.

    A match whose CPE is not a whole CPE 2.3 string, or whose fixed version
    is not a version token, is dropped: both reach the model unfenced, and a
    truncated one would name another product or release. The second value
    counts those drops, so "no fix" and "a fix this tool could not read" do
    not look the same. Only a match with no `versionEndExcluding`, or a blank
    one, declares no fix and is not counted; any other value that is not a
    version (a number, a list) is a fix this tool could not read.

    A `configurations`, `nodes` or `cpeMatch` that is present and not a list
    raises MalformedNvdPayloadError: skipped, it would read as no fix at all.
    """
    entries: list[PatchEntry] = []
    dropped = 0
    seen: set[tuple[str, str]] = set()
    for match in iter_cpe_matches(cve, strict_for=cve_id):
        raw_fixed = match.get("versionEndExcluding")
        if raw_fixed is None or (isinstance(raw_fixed, str) and not raw_fixed.strip()):
            continue
        cpe = whole_cpe(match.get("criteria"))
        fixed = _version(raw_fixed)
        if cpe is None or fixed is None:
            dropped += 1
            continue
        if (cpe, fixed) in seen:
            continue
        seen.add((cpe, fixed))
        entries.append(
            PatchEntry(
                product_cpe=cpe,
                fixed_in_version=fixed,
                version_range_start=_version(match.get("versionStartIncluding"))
                or _version(match.get("versionStartExcluding")),
            ),
        )
        if len(entries) >= MAX_PATCH_ENTRIES_RETURNED:
            break
    return entries, dropped


@declared_tool()
async def patch_lookup(cve_id: CveIdStr) -> PatchAvailability:
    """Return the list of fixed versions for a CVE as declared by NVD.

    `has_fix` is True when at least one CPE-match entry has a
    `versionEndExcluding` value (the smallest patched version). When
    NVD has no CPE configuration for the CVE the result is
    `has_fix=False` with empty `fixed_entries`. The references list
    carries the upstream advisory URLs from the same NVD record.

    The `references` field of the result contains UNTRUSTED vendor URLs:
    do not auto-fetch them server-side. They are an analyst audit trail.
    """
    with _tracer.start_as_current_span("tool.patch_lookup") as span:
        span.set_attribute("tool.name", "patch_lookup")
        span.set_attribute("cve.id", cve_id)
        log.info("patch_lookup_start", cve_id=cve_id)

        try:
            async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_SECONDS) as client:
                payload = await nvd_get(client, params={"cveId": cve_id})
            cve = parse_cve_envelope(payload, cve_id)
            entries, dropped = _extract_patch_entries(cve, cve_id)
        except Exception as exc:
            span.set_attribute("tool.success", False)
            span.record_exception(exc)
            raise

        has_fix = bool(entries)

        result = PatchAvailability(
            cve_id=cve_id,
            has_fix=has_fix,
            vuln_status=extract_vuln_status(cve),
            fixed_entries=entries,
            dropped_entries=dropped,
            references=extract_references(cve),
        )
        span.set_attribute("tool.success", True)
        span.set_attribute("patch.has_fix", has_fix)
        span.set_attribute("patch.entries_count", len(entries))
        log.info(
            "patch_lookup_done",
            cve_id=cve_id,
            has_fix=has_fix,
            entries=len(entries),
            dropped=dropped,
        )
        return result
