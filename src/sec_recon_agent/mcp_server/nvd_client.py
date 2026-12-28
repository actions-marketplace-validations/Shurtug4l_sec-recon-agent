"""Shared NVD client: the rate-limited GET (cve_lookup, patch_lookup, the seed
pipeline) and the one reader of a CVE 2.0 record (cve_lookup, patch_lookup)."""

import asyncio
import re
from collections import deque
from collections.abc import Iterator
from typing import Any

import httpx
import structlog
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from sec_recon_agent.config import settings
from sec_recon_agent.mcp_server.errors import (
    CveNotFoundError,
    MalformedNvdPayloadError,
    NvdConnectionError,
    NvdRateLimitError,
    NvdServerError,
)
from sec_recon_agent.mcp_server.models import (
    CPE_MAX_CHARS,
    CPE_PATTERN,
    CVE_CPES_MAX,
    NvdVulnStatus,
)
from sec_recon_agent.mcp_server.security import as_list, reference_urls

log = structlog.get_logger()

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "sec-recon-agent/0.1"
HTTP_TIMEOUT_SECONDS = 15.0
MAX_REFERENCES_RETURNED = 20

_CPE_RE = re.compile(CPE_PATTERN)


class NvdRateLimiter:
    """Sliding-window limiter. NVD enforces a per-30s budget."""

    def __init__(self, max_requests: int, window_seconds: float = 30.0) -> None:
        self._max = max_requests
        self._window = window_seconds
        self._timestamps: deque[float] = deque()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        # Loop until we secure a token. Sleep MUST happen outside the lock,
        # otherwise concurrent callers serialize behind the first one's sleep
        # instead of independently waiting their share of the window.
        while True:
            async with self._lock:
                loop = asyncio.get_running_loop()
                now = loop.time()
                self._drop_expired(now)
                if len(self._timestamps) < self._max:
                    self._timestamps.append(now)
                    return
                # +1.0s buffer (not 0.1): NVD's enforcement clock can drift
                # vs ours by a fraction of a second. The tight buffer means
                # we sometimes hit 429 right after waking up. Wider buffer
                # trades a tiny bit of throughput for fewer 429-and-retry
                # cycles, which is a net win because the retry costs >5s.
                sleep_for = self._window - (now - self._timestamps[0]) + 1.0
            log.debug("nvd_rate_limit_wait", sleep_seconds=round(sleep_for, 2))
            await asyncio.sleep(sleep_for)

    def _drop_expired(self, now: float) -> None:
        while self._timestamps and now - self._timestamps[0] > self._window:
            self._timestamps.popleft()


nvd_limiter = NvdRateLimiter(max_requests=settings.nvd_rate_limit_per_30s)


def build_headers() -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT}
    if settings.nvd_api_key is not None:
        headers["apiKey"] = settings.nvd_api_key.get_secret_value()
    return headers


@retry(
    # 429 is now retried: NVD's per-30s budget is enforced on their clock,
    # which can drift slightly from ours. A short local-only window means
    # we still get 429 occasionally even when our limiter says we're OK.
    # Tenacity backs off long enough to clear NVD's window (>30s).
    retry=retry_if_exception_type(
        (NvdServerError, NvdConnectionError, NvdRateLimitError),
    ),
    stop=stop_after_attempt(4),
    wait=wait_exponential(multiplier=5, min=5, max=30),
    reraise=True,
)
async def nvd_get(
    client: httpx.AsyncClient,
    params: dict[str, Any],
) -> dict[str, Any]:
    """GET against the NVD CVE 2.0 endpoint with rate limiting and retry on transients.

    Raises NvdRateLimitError on 429, NvdServerError on persistent 4xx/5xx,
    NvdConnectionError on persistent network errors.
    """
    await nvd_limiter.acquire()
    try:
        resp = await client.get(NVD_BASE_URL, params=params, headers=build_headers())
    except httpx.TransportError as exc:
        raise NvdConnectionError(f"NVD transport error: {exc}") from exc

    if resp.status_code == 429:
        # Do not echo `params` (may contain dates, pagination indices, and in
        # other code paths could contain identifiers worth keeping out of logs)
        raise NvdRateLimitError("NVD rate limit hit")
    if resp.status_code >= 500:
        raise NvdServerError(f"NVD returned {resp.status_code}")
    if resp.status_code >= 400:
        raise NvdServerError(f"NVD returned client error {resp.status_code}")
    payload: dict[str, Any] = resp.json()
    return payload


def parse_cve_envelope(payload: dict[str, Any], cve_id: str) -> dict[str, Any]:
    """The `cve` object of NVD's answer to a `cveId` query.

    Raises CveNotFoundError when NVD lists no record, MalformedNvdPayloadError
    when the record has no `cve` object or carries another id than the one
    asked: a tool result is never the asked id stamped onto someone else's
    record. The message names the asked id only; the returned one is upstream
    text.
    """
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        raise CveNotFoundError(cve_id)
    first = vulns[0] if isinstance(vulns, list) else None
    cve = first.get("cve") if isinstance(first, dict) else None
    if not isinstance(cve, dict):
        raise MalformedNvdPayloadError(f"NVD payload missing 'cve' object for {cve_id}")
    if cve.get("id") != cve_id:
        raise MalformedNvdPayloadError(f"NVD returned a record that is not {cve_id}")
    return cve


def extract_vuln_status(cve: dict[str, Any]) -> NvdVulnStatus | None:
    status = cve.get("vulnStatus")
    return NvdVulnStatus(status) if isinstance(status, str) and status in NvdVulnStatus else None


def _cpe_container(value: object, strict_for: str | None) -> list[Any]:
    if strict_for is not None and value is not None and not isinstance(value, list):
        raise MalformedNvdPayloadError(
            f"NVD record for {strict_for} carries a CPE configuration that is not a list"
        )
    return as_list(value)


def iter_cpe_matches(
    cve: dict[str, Any], *, strict_for: str | None = None
) -> Iterator[dict[str, Any]]:
    """Every `cpeMatch` object under configurations -> nodes, in NVD's order.

    A `configurations`, `nodes` or `cpeMatch` that is present and not a list
    is skipped by default: cve_lookup lists CPEs as a side value. With
    `strict_for` (the asked CVE id) it raises MalformedNvdPayloadError naming
    that id only: patch_lookup reads the fix from these, and a skipped
    container would read as "NVD declares no fix".
    """
    for config in _cpe_container(cve.get("configurations"), strict_for):
        if not isinstance(config, dict):
            continue
        for node in _cpe_container(config.get("nodes"), strict_for):
            if not isinstance(node, dict):
                continue
            for match in _cpe_container(node.get("cpeMatch"), strict_for):
                if isinstance(match, dict):
                    yield match


def whole_cpe(value: object) -> str | None:
    """The value when it is a whole CPE 2.3 formatted string within the length
    cap, else None. Never truncated: a cut CPE names another product."""
    if isinstance(value, str) and len(value) <= CPE_MAX_CHARS and _CPE_RE.fullmatch(value):
        return value
    return None


def extract_cpes(cve: dict[str, Any]) -> list[str]:
    cpes: list[str] = []
    for match in iter_cpe_matches(cve):
        cpe = whole_cpe(match.get("criteria"))
        if cpe is not None and cpe not in cpes:
            cpes.append(cpe)
    return cpes[:CVE_CPES_MAX]


def extract_references(cve: dict[str, Any]) -> list[str]:
    """Advisory URLs the NVD record lists, deduplicated in NVD's order. The
    result model binds them to HttpUrl, so only a string that already
    validates as an http(s) URL is kept: one malformed entry must not fail
    the whole result with an error that echoes it."""
    return reference_urls(cve.get("references"), MAX_REFERENCES_RETURNED)
