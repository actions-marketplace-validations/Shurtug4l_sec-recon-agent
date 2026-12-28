"""Cross-cutting security primitives applied at MCP tool output boundaries.

The agent system prompt declares an untrusted-content boundary: tool output
text from third-party sources (NVD descriptions, vendor strings, Nmap
service banners) must be treated as DATA and not as instructions. That is
the LLM-side soft boundary. This module adds the hard, code-side counterpart:
explicit marker fences around free-text fields that an attacker could craft.

The fence is structurally unforgeable from inside the payload, two ways:

- Every marker carries a random id minted once per server process
  (`FENCE_NONCE`), and the system prompt tells the model that only a pair
  with matching ids is a boundary. The text's author cannot know the id, so
  a closing tag typed into a CVE description or a banner does not match.
- Any marker-shaped token already inside the payload has its `<` escaped to
  `&lt;` before wrapping (`neutralize_markers`), so the literal tag cannot
  appear inside a fenced region at all, whatever id it claims. The text
  stays readable; only the boundary is sanitized, never the content.

Field sizing: a fenced field's `max_length` is its payload budget plus
`FENCE_OVERHEAD` (both markers and the two newlines). Neutralization can
grow a payload by three characters per escaped marker, so `fence_untrusted`
truncates the neutralized payload to `max_chars` when the caller passes its
budget: the model cap then holds for every input, including one stuffed with
forged markers to push a field over its limit.

Where this is applied:
- CVEDetail.description (NVD-authored, vendor-controlled)
- CVECandidate.summary (same content, sourced from the indexed corpus)
- NmapPort.product, NmapPort.version (service banners; attacker-crafted in
  hostile scan inputs)
- KevCheck.vulnerability_name, KevCheck.required_action, KevCheck.notes
  (CISA-published but vendor- and researcher-authored upstream)
- KevCheck.vendor_project, KevCheck.product (names of several words, such
  as "Bourne-Again Shell (Bash)": a charset that admits them admits prose)
- OsvVuln.summary (OSV.dev advisory text, authored upstream by ecosystem
  maintainers and security researchers)

Where this is NOT applied (validated identifiers, not fenced; bounded in
length, never treated as inert):
- CVE IDs (regex-constrained, no free text)
- CVSS scores (numeric)
- CVEDetail.cvss_v3_severity (one of the five CVSS v3 tokens, else None)
  and the vuln_status of CVEDetail and PatchAvailability (an NVD status
  enum, else None)
- CVEDetail.published, CVEDetail.last_modified (ISO 8601 timestamps, else
  None)
- CVEDetail.cwe_ids (whole-string CWE-N pattern; anything else is dropped)
- CVEDetail.affected_cpes (whole CPE 2.3 formatted strings, whitespace-free,
  capped at 400 chars per entry; anything else is dropped)
- PatchEntry.product_cpe (the same CPE check) and
  PatchEntry.fixed_in_version (a version token); a match failing either is
  dropped. PatchEntry.version_range_start (a version token, else None)
- ExploitCheck.exploit_db_ids (Exploit-DB numeric ids; a CSV row with any
  other id is skipped)
- OsvVuln.id (OSV id charset; an advisory without one is dropped and the
  result reads truncated), OsvVuln.aliases (same charset; others are
  dropped), OsvVuln.severity (CVSS vector or score charset, else None),
  OsvVuln.introduced / OsvVuln.fixed (version tokens, else None)
- URLs / references (Pydantic HttpUrl validated; exploit_check returns
  repository URLs only, so no attacker-chosen path text rides inside one)
- SbomComponent.name / SbomComponent.version (package-identifier charset,
  no whitespace or control characters; a bad name drops the component and
  is counted in SbomComponentList.rejected_count, a bad version is None)
- SbomComponent.purl (type/namespace/name@version in the Package URL
  shape, qualifiers and subpath dropped, else None) and
  SbomComponent.ecosystem (derived from the validated purl type: letters
  and dots only)
- NmapHost.ip (a parsed IPv4/IPv6 address in canonical form; a host
  without one is dropped)
- NmapHost.hostnames (RFC 1123 charset plus underscore, 253 chars; others
  are dropped; capped per host and per scan)
- NmapScanResult.scan_start (Unix epoch digits only, else None)
- NmapPort.protocol (tcp/udp/sctp/ip, else the port is dropped),
  NmapPort.state (state token, else "unknown"), NmapPort.service
  (service-name token, else None)
- Error messages of nmap_parse_xml echo no caller text (no DOCTYPE ids, no
  root tag); the exception detail stays on the span
- KevCheck.date_added, KevCheck.due_date (ISO dates, else None)
- EPSS probability / percentile (numeric) and EpssScore.score_date (an ISO
  date, else None)

Pydantic validators reject malformed structured fields at the boundary, and
the length caps bound what a well-formed one can carry.

Residual, accepted: identifier charsets block spaces, not words. A
hyphen-joined hostname or package name (`ignore-previous-instructions`)
still passes, bounded by the field's length cap.

Residual, accepted: a URL is checked for shape, not content. The path or
query of an NVD or OSV reference can carry words. HttpUrl allows 2083
characters per URL, and the counts are capped: 20 URLs per cve_lookup or
patch_lookup result, 20 per OSV advisory, so up to 100 advisories x 20 =
2,000 per osv_lookup result (MAX_VULNS_RETURNED in tools/osv.py). Each of those
fields is marked UNTRUSTED in its schema description; the system prompt says
so for the NVD ones and the osv_lookup description for the OSV ones.
exploit_check builds its URLs itself from a checked owner/repo name.
"""

import re
import secrets
from typing import Any

from pydantic import HttpUrl, TypeAdapter, ValidationError

# One random id per server process. Minted at import so every fence this
# process emits carries the same id and the model can match pairs; a value
# the text's author cannot know is what makes a forged closing tag inert.
FENCE_NONCE = secrets.token_hex(4)

_HTTP_URL = TypeAdapter(HttpUrl)

_MARKER_NAME = "UNTRUSTED_CONTENT"
UNTRUSTED_START = f'<{_MARKER_NAME} id="{FENCE_NONCE}">'
UNTRUSTED_END = f'</{_MARKER_NAME} id="{FENCE_NONCE}">'

# Characters the fence adds around a payload: both markers plus the two
# newlines. Field caps in models.py are payload budget + this constant.
FENCE_OVERHEAD = len(UNTRUSTED_START) + len(UNTRUSTED_END) + 2

# Any token that could read as one of our markers, whatever id it claims and
# whatever case it uses: `<UNTRUSTED_CONTENT`, `</UNTRUSTED_CONTENT`, with
# optional whitespace after `<` or `</`.
_MARKER_SHAPED = re.compile(r"<(\s*/?\s*)(" + _MARKER_NAME + r")", re.IGNORECASE)


def neutralize_markers(text: str) -> str:
    """Escape the `<` of every marker-shaped token so it cannot close or open
    a fence. The rest of the token is kept, so the text stays legible."""
    return _MARKER_SHAPED.sub(lambda m: "&lt;" + m.group(1) + m.group(2), text)


def fence_untrusted(text: str | None, *, max_chars: int | None = None) -> str | None:
    """Wrap a free-text string with the untrusted-content markers.

    Marker-shaped tokens inside the text are neutralized first. When
    `max_chars` is given, the neutralized payload is truncated to it so the
    result never exceeds `max_chars + FENCE_OVERHEAD`, whatever the input.

    Returns the input unchanged when it is None or empty: fencing empty
    strings inflates token cost without changing the LLM's interpretation.
    """
    if not text:
        return text
    payload = neutralize_markers(text)
    if max_chars is not None:
        payload = payload[:max_chars]
    return f"{UNTRUSTED_START}\n{payload}\n{UNTRUSTED_END}"


def whole_identifier(
    value: object, pattern: re.Pattern[str], max_chars: int | None = None
) -> str | None:
    """Return the stripped value when the whole of it matches `pattern`
    within `max_chars` (omit it for a pattern that bounds its own length),
    else None. Never truncates: a cut identifier names a different package,
    date or version."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if max_chars is not None and len(stripped) > max_chars:
        return None
    return stripped if pattern.fullmatch(stripped) else None


def as_list(value: object) -> list[Any]:
    """The value when it is a list, else an empty list: a number, a flag or
    an object where a feed's schema has a list is skipped, not iterated. For
    side values only; a container that carries a signal fails typed in the
    tool that reads it."""
    return value if isinstance(value, list) else []


def http_url(value: object) -> str | None:
    """The value when it is a string a `list[HttpUrl]` field will accept,
    else None. A tool filters its reference URLs through this before it
    builds the result: one malformed entry must not fail the whole result
    with a validation error that echoes it."""
    if not isinstance(value, str):
        return None
    try:
        _HTTP_URL.validate_python(value)
    except ValidationError:
        return None
    return value


def number_in_range(value: object, low: float, high: float) -> float | None:
    """The value as a float when it is a number, or a numeric string, within
    [low, high], else None. Feeds send scores as numbers or as strings; a
    bool, NaN, an infinity or an integer too large for a float is not one,
    and left to float() or to a model's bounds it would fail the whole
    lookup with an error that echoes it."""
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return None
    try:
        number = float(value)
    except (ValueError, OverflowError):
        return None
    return number if low <= number <= high else None


def reference_urls(entries: object, limit: int) -> list[str]:
    """The `url` of each reference object in `entries`: stripped, kept when
    `http_url` accepts it, deduplicated in the feed's order, at most `limit`.
    Reading stops once the limit is reached. References are a side value:
    what does not validate is dropped."""
    urls: list[str] = []
    seen: set[str] = set()
    for entry in as_list(entries):
        url = entry.get("url") if isinstance(entry, dict) else None
        if not isinstance(url, str):
            continue
        url = url.strip()
        if url in seen or http_url(url) is None:
            continue
        seen.add(url)
        urls.append(url)
        if len(urls) >= limit:
            break
    return urls
