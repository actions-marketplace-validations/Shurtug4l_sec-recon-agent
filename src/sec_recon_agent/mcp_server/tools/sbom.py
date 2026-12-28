"""SBOM ingestion: normalize CycloneDX / SPDX / requirements.txt into a
typed component list.

Deterministic, no network. The downstream agent uses the component list
to fan out per-component CVE searches via the existing tools — keeping
that fan-out in the agent loop (and not inside this tool) preserves the
single responsibility of each tool and lets the user see each
component's triage in `reasoning_chain`.

Supported formats and the fields we extract:
- CycloneDX 1.x JSON  -> bom.components[].{name, version, purl}
- SPDX 2.x JSON       -> packages[].{name, versionInfo, externalRefs purl}
- requirements.txt    -> line per package; only a `name==version` pin carries
                         a version, any other specifier yields version=None

Anything more exotic (CycloneDX XML, SPDX tag-value, lockfiles) raises
UnsupportedSbomFormatError. The caller can convert and retry.

requirements.txt lines the parser cannot follow (`-r`, `-e` with any target,
`-e .` included, URLs, paths) are counted in `rejected_count`: each one may
stand for dependencies that were never read. Lines that add no dependency
(index and binary options, `-c` constraints) are neither components nor
rejections.

Every extracted field is caller-supplied text that reaches the model
unfenced, so each one is validated as an identifier rather than truncated:
a name outside the package-identifier charset drops the component (counted
in `rejected_count`), a bad version or purl becomes None.
"""

import json
import re
from collections.abc import Iterator
from enum import Enum
from typing import Annotated, Any, NamedTuple

import structlog
from pydantic import Field

from sec_recon_agent.mcp_server.effects import declared_tool
from sec_recon_agent.mcp_server.errors import (
    MalformedSbomPayloadError,
    UnsupportedSbomFormatError,
)
from sec_recon_agent.mcp_server.models import (
    SBOM_NAME_CHARS,
    SBOM_NAME_PATTERN,
    SBOM_PURL_CHARS,
    SBOM_PURL_PATTERN,
    SBOM_VERSION_CHARS,
    SBOM_VERSION_PATTERN,
    SbomComponent,
    SbomComponentList,
)
from sec_recon_agent.mcp_server.security import whole_identifier
from sec_recon_agent.observability import get_tracer

log = structlog.get_logger()
_tracer = get_tracer()

SBOM_MAX_CONTENT_BYTES = 5 * 1024 * 1024  # 5 MB
SBOM_MAX_COMPONENTS = 500
# Heuristic regex for a requirements.txt line. Intentionally strict: a
# stray free-text line should not become a phantom component. Group 2 is
# the whole version specifier (one or more comma-separated clauses).
_REQ_CLAUSE = r"(?:===|==|>=|<=|~=|!=|>|<)\s*[A-Za-z0-9][A-Za-z0-9._+!*\-]*"
_REQ_LINE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*"
    r"(?:\[[^\]]*\])?"  # optional extras
    rf"\s*({_REQ_CLAUSE}(?:\s*,\s*{_REQ_CLAUSE})*)?"
    r"\s*(?:;.*)?$",
)
# The only specifier that names the installed version: a single `==` pin
# with no wildcard. A range bound (`<5.4`, `>=2.6.0`) is not a version, and
# querying it would test a version the line may even exclude.
_REQ_PIN = re.compile(r"^==\s*([A-Za-z0-9][A-Za-z0-9._+!\-]*)$")
# pip's comment rule: `#` at line start or after whitespace, to end of line.
_REQ_COMMENT = re.compile(r"(^|\s)#.*$")
# A per-requirement hash option (pip-compile, `uv export`): `--hash=alg:digest`
# as one token, or `--hash` followed by `alg:digest`.
_REQ_HASH_VALUE = r"[A-Za-z0-9]+:[A-Fa-f0-9]+"
_REQ_HASH = re.compile(rf"^--hash={_REQ_HASH_VALUE}$")
_REQ_HASH_ARG = re.compile(rf"^{_REQ_HASH_VALUE}$")
# Option lines that add no dependency: where and how pip installs, and
# constraints files, which narrow versions without ever adding a package.
# `-r` and `-e` are deliberately absent: an included file, and a project
# installed from its source tree, both bring dependencies nobody read.
_REQ_NO_DEPENDENCY_OPTIONS = frozenset(
    {
        "-i",
        "--index-url",
        "--extra-index-url",
        "--trusted-host",
        "-f",
        "--find-links",
        "--no-binary",
        "--only-binary",
        "--prefer-binary",
        "--require-hashes",
        "--pre",
        "--no-index",
        "--use-feature",
        "-c",
        "--constraint",
    }
)
# CycloneDX component types that describe the scanned tree, not a dependency
# in it (syft's files and OS node). `application` is judged separately, see
# _is_non_package.
_CDX_NON_PACKAGE_TYPES = frozenset({"file", "operating-system"})
# The SPDX counterpart, on `primaryPackagePurpose` (see _is_spdx_non_package).
_SPDX_NON_PACKAGE_PURPOSES = frozenset({"FILE", "OPERATING-SYSTEM", "CONTAINER"})


class _Skipped(Enum):
    """A source entry that did not become a component."""

    REJECTED = "rejected"
    NON_PACKAGE = "non_package"


_Entry = SbomComponent | _Skipped
_PURL_ECOSYSTEM = re.compile(r"^pkg:([a-z]+)/")
_NAME_RE = re.compile(SBOM_NAME_PATTERN)
_VERSION_RE = re.compile(SBOM_VERSION_PATTERN)
_PURL_RE = re.compile(SBOM_PURL_PATTERN)
# Percent-escapes an identifier needs (`%40` for an npm scope, `/`, `+`, `:`).
# Any other escape, `%20` above all, would let encoded prose through the
# charset, so a purl carrying one becomes None.
_PURL_FOREIGN_ESCAPE = re.compile(r"%(?!40|2[Ff]|2[Bb]|3[Aa])")
# purl type (https://github.com/package-url/purl-spec) -> OSV ecosystem
# spelling (https://ossf.github.io/osv-schema/#affectedpackage-field). The two
# vocabularies diverge (purl is lowercase, OSV is cased), so a raw purl type
# fed to osv_lookup would be rejected by its OsvEcosystem Literal for six of the
# seven ecosystems we support. Map here so ecosystem is OSV-query-ready.
_PURL_TYPE_TO_OSV = {
    "pypi": "PyPI",
    "npm": "npm",
    "golang": "Go",
    "cargo": "crates.io",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "maven": "Maven",
}


def _detect_format(content: str) -> str:
    """Return 'cyclonedx', 'spdx', 'requirements', or raise."""
    stripped = content.lstrip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise MalformedSbomPayloadError(f"JSON-shaped SBOM failed to parse: {exc}") from exc
        if not isinstance(payload, dict):
            raise UnsupportedSbomFormatError("SBOM root must be a JSON object")
        if "bomFormat" in payload or "components" in payload:
            return "cyclonedx"
        if "spdxVersion" in payload or "packages" in payload:
            return "spdx"
        raise UnsupportedSbomFormatError(
            "JSON SBOM did not match CycloneDX or SPDX shape",
        )
    # Not JSON: try requirements.txt heuristic. We require >= 1 line to
    # match the regex; pure prose blobs are rejected.
    lines = _requirement_lines(stripped)
    if not lines:
        raise UnsupportedSbomFormatError("empty SBOM payload")
    if any(_REQ_LINE.match(ln) for ln in lines[:50]):
        return "requirements"
    raise UnsupportedSbomFormatError(
        "non-JSON SBOM did not match requirements.txt heuristic",
    )


def _ecosystem_from_purl(purl: str | None) -> str | None:
    """Return the OSV ecosystem spelling for a purl, or None.

    For the seven ecosystems osv_lookup supports, this yields the exact OSV
    Literal value so the hint can be passed straight to osv_lookup. For any
    other purl type we return the raw lowercase type (still a useful hint, but
    not an osv_lookup ecosystem).
    """
    if not purl:
        return None
    m = _PURL_ECOSYSTEM.match(purl)
    if not m:
        return None
    purl_type = m.group(1)
    return _PURL_TYPE_TO_OSV.get(purl_type, purl_type)


def _purl_core(purl: Any) -> Any:
    """The purl without its `?qualifiers` and `#subpath`.

    Qualifiers and subpath are free-form key=value text (percent-encoded
    prose passes any charset), and nothing downstream reads them: type,
    namespace, name and version are what identify the package.
    """
    if not isinstance(purl, str):
        return purl
    return purl.split("#", 1)[0].split("?", 1)[0]


def _usable_purl(purl: Any) -> str | None:
    """The validated purl core, or None when it is not a usable purl."""
    valid_purl = whole_identifier(_purl_core(purl), _PURL_RE, SBOM_PURL_CHARS)
    if valid_purl is not None and _PURL_FOREIGN_ESCAPE.search(valid_purl):
        return None
    return valid_purl


def _component(
    name: str, version: Any, purl: Any, *, ecosystem: str | None = None
) -> SbomComponent | None:
    """Build a component from raw fields, or None when the name is not a
    valid package identifier. A bad version or purl degrades to None."""
    valid_name = whole_identifier(name, _NAME_RE, SBOM_NAME_CHARS)
    if valid_name is None:
        return None
    valid_purl = _usable_purl(purl)
    return SbomComponent(
        name=valid_name,
        version=whole_identifier(version, _VERSION_RE, SBOM_VERSION_CHARS),
        ecosystem=ecosystem if ecosystem is not None else _ecosystem_from_purl(valid_purl),
        purl=valid_purl,
    )


def _is_non_package(entry: dict[str, Any]) -> bool:
    """True for a CycloneDX node that describes the tree, not a dependency.

    A `file` or `operating-system` node, or an `application` node without a
    version, unless it carries a purl the gate can look up (_scannable):
    something scannable is never set aside on the word of its `type`. A
    purl of any other type (`pkg:oci/...`, `pkg:generic/...`) identifies
    the node and still leaves nothing to scan it by; kept, it would be a
    gap nobody can close. Nodes of every other type are not judged here: a
    `library` with such a purl is a real gap.
    """
    if _scannable(entry.get("purl")):
        return False
    node_type = entry.get("type")
    if not isinstance(node_type, str):
        return False
    if node_type == "application":
        return not _has_text(entry.get("version"))
    return node_type in _CDX_NON_PACKAGE_TYPES


def _has_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _scannable(purl: Any) -> bool:
    """True for a usable purl whose type is one of the ecosystems the gate
    looks up in OSV (the keys of _PURL_TYPE_TO_OSV)."""
    usable = _usable_purl(purl)
    match = _PURL_ECOSYSTEM.match(usable) if usable is not None else None
    return match is not None and match.group(1) in _PURL_TYPE_TO_OSV


def _entry_list(holder: dict[str, Any], key: str, label: str, *, gate: bool) -> list[Any]:
    """The list of entries under `key`.

    The tool path keeps its historical reading: any falsy value is an empty
    list. The gate refuses a value that is present and not a list, because
    `"components": {}` read as "no components" is a document that passes.
    An absent key or a JSON null lists nothing on both paths.
    """
    value = holder.get(key)
    if value is None or (not gate and not value):
        return []
    if not isinstance(value, list):
        raise MalformedSbomPayloadError(f"{label} must be a list")
    return value


def _cyclonedx_nodes(payload: dict[str, Any], *, gate: bool) -> Iterator[tuple[Any, bool]]:
    """The entries of `components`, each with whether it is the document
    root: the top level, and with `gate` the root (`metadata.component`)
    first and every nested `components` list too, in document order (a
    parent, then its children).

    An explicit stack, not recursion: how deep the document nests is its
    author's choice, and the interpreter's recursion limit is not a parser.
    """
    label = "CycloneDX 'components'"
    top = _entry_list(payload, "components", label, gate=gate)
    if not gate:
        for entry in top:
            yield entry, False
        return
    stack: list[Iterator[tuple[Any, bool]]] = [((entry, False) for entry in top)]
    metadata = payload.get("metadata")
    if isinstance(metadata, dict) and metadata.get("component") is not None:
        # On top of the stack: read first, its nested components with it.
        stack.append(iter([(metadata["component"], True)]))
    while stack:
        for entry, is_root in stack[-1]:
            yield entry, is_root
            if isinstance(entry, dict) and entry.get("components") is not None:
                children = _entry_list(entry, "components", label, gate=True)
                stack.append((child, False) for child in children)
                break
        else:
            stack.pop()


def _iter_cyclonedx(payload: dict[str, Any], *, gate: bool) -> Iterator[_Entry]:
    for entry, is_root in _cyclonedx_nodes(payload, gate=gate):
        if not isinstance(entry, dict):
            if gate:
                yield _Skipped.REJECTED
            continue
        # Before the name is looked at: a file is a file whatever it is
        # called, not a package with a bad name. The root is the project
        # under examination, not one of its dependencies: always set aside,
        # whatever type, version or purl it carries, and never looked up.
        # (`is_root` is only ever true on the gate path.)
        if gate and (is_root or _is_non_package(entry)):
            yield _Skipped.NON_PACKAGE
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            if gate:
                yield _Skipped.REJECTED
            continue
        component = _component(name, entry.get("version"), entry.get("purl"))
        yield component if component is not None else _Skipped.REJECTED


def _spdx_purl(entry: dict[str, Any], *, gate: bool = False) -> str | None:
    refs = entry.get("externalRefs") or []
    if gate and not isinstance(refs, list):
        return None
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        if ref.get("referenceType") == "purl" and isinstance(ref.get("referenceLocator"), str):
            locator: str = ref["referenceLocator"]
            return locator
    return None


def _spdx_document_roots(payload: dict[str, Any]) -> frozenset[str]:
    """SPDXIDs of the packages the document says it describes: listed in
    `documentDescribes`, or the target of a DESCRIBES relationship from
    SPDXRef-DOCUMENT. That is the scanned directory or image itself."""
    roots: set[str] = set()
    described = payload.get("documentDescribes")
    if isinstance(described, list):
        roots.update(item for item in described if isinstance(item, str))
    relationships = payload.get("relationships")
    if isinstance(relationships, list):
        for rel in relationships:
            if (
                isinstance(rel, dict)
                and rel.get("spdxElementId") == "SPDXRef-DOCUMENT"
                and rel.get("relationshipType") == "DESCRIBES"
                and isinstance(rel.get("relatedSpdxElement"), str)
            ):
                roots.add(rel["relatedSpdxElement"])
    return frozenset(roots)


def _sole_spdx_root(payload: dict[str, Any], roots: frozenset[str]) -> str | None:
    """The SPDXID of the document root, when there is exactly one: the
    document describes one element and one package carries that id. A
    duplicated id (invalid SPDX) names no single project, and treating
    every carrier as the root would hide the others."""
    if len(roots) != 1:
        return None
    (root,) = roots
    packages = payload.get("packages")
    if not isinstance(packages, list):
        return None
    carriers = sum(1 for p in packages if isinstance(p, dict) and p.get("SPDXID") == root)
    return root if carriers == 1 else None


def _is_spdx_non_package(
    entry: dict[str, Any], roots: frozenset[str], sole_root: str | None
) -> bool:
    """True for an SPDX package that describes the tree, not a dependency.

    The document root, always, when there is exactly one (_sole_spdx_root):
    it is the project under examination, whatever purl or version it
    carries, and it is never looked up. A document that describes several
    elements names what it covers, not one project: none of them is set
    aside for being described, or a list of real dependencies would vanish
    without a gap. Otherwise a package the gate could not look up anyway
    (no _scannable purl) is set aside when its `primaryPackagePurpose` is
    FILE, OPERATING-SYSTEM or CONTAINER, when it is APPLICATION without a
    version (the twin of the CycloneDX `application` node), or when it is
    described without being the sole root and has no version.
    """
    spdx_id = entry.get("SPDXID")
    if sole_root is not None and spdx_id == sole_root:
        return True
    described = isinstance(spdx_id, str) and spdx_id in roots
    if _scannable(_spdx_purl(entry, gate=True)):
        return False
    purpose = entry.get("primaryPackagePurpose")
    if isinstance(purpose, str) and purpose in _SPDX_NON_PACKAGE_PURPOSES:
        return True
    has_version = _has_text(entry.get("versionInfo"))
    return (purpose == "APPLICATION" or described) and not has_version


def _iter_spdx(payload: dict[str, Any], *, gate: bool) -> Iterator[_Entry]:
    roots = _spdx_document_roots(payload) if gate else frozenset()
    sole_root = _sole_spdx_root(payload, roots) if gate else None
    for entry in _entry_list(payload, "packages", "SPDX 'packages'", gate=gate):
        if not isinstance(entry, dict):
            if gate:
                yield _Skipped.REJECTED
            continue
        if gate and _is_spdx_non_package(entry, roots, sole_root):
            yield _Skipped.NON_PACKAGE
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            if gate:
                yield _Skipped.REJECTED
            continue
        component = _component(name, entry.get("versionInfo"), _spdx_purl(entry, gate=gate))
        yield component if component is not None else _Skipped.REJECTED


def _requirement_lines(content: str) -> list[str]:
    """Logical requirements.txt lines, read the way pip reads them.

    A trailing backslash continues onto the next physical line, `#` opens a
    comment at line start or after whitespace, blank lines drop out, and
    trailing `--hash` options are removed. Whitespace runs collapse to one
    space first, so no regex applied later can backtrack across a long run.
    Lines that add no dependency (see _names_no_dependency) drop out too.
    """
    lines: list[str] = []
    # Continuation parts are joined once per logical line: appending to a
    # str in the loop is linear only by a CPython optimization.
    pending: list[str] = []
    # The final "" flushes a continuation left open on the last line.
    for raw in [*content.splitlines(), ""]:
        is_comment = raw.lstrip().startswith("#")
        if raw.endswith("\\") and not is_comment:
            pending.append(raw[:-1])
            continue
        # pip joins continued lines with no separator, except before a
        # comment line, which always ends the requirement.
        pending.append(" " + raw if is_comment else raw)
        joined = "".join(pending)
        pending = []
        tokens = _REQ_COMMENT.sub("", " ".join(joined.split())).split(" ")
        # A line holding nothing but a hash stays whole: it is an orphan the
        # parser must count, not a requirement to trim away.
        while len(tokens) > 1:
            if _REQ_HASH.match(tokens[-1]):
                tokens.pop()
            elif len(tokens) > 2 and tokens[-2] == "--hash" and _REQ_HASH_ARG.match(tokens[-1]):
                del tokens[-2:]
            else:
                break
        if tokens[0] and not _names_no_dependency(tokens):
            lines.append(" ".join(tokens))
    return lines


def _names_no_dependency(tokens: list[str]) -> bool:
    """True for a requirements.txt line that adds no package to the tree:
    an install-configuration option or a constraints include. Such a line
    is neither a component nor a rejection.

    pip reads every option on a line, so every option token has to be one
    of the harmless ones: `--pre -r extra.txt` still includes a file. `-e`
    is never one of them, `-e .` included: installing the project brings in
    the dependencies its own metadata declares, and none of them is here.
    """
    if not tokens[0].startswith("-"):
        return False
    options = (token.split("=", 1)[0] for token in tokens if token.startswith("-"))
    return all(option in _REQ_NO_DEPENDENCY_OPTIONS for option in options)


def _iter_requirements(content: str) -> Iterator[_Entry]:
    # _REQ_LINE already restricts the name and version charsets; _component
    # adds the length bound, so an over-long name is counted, not truncated.
    # A line that is not one named requirement and may stand for
    # dependencies this parser never saw (`-r`, an editable install, a
    # URL, a path) is counted as well.
    for line in _requirement_lines(content):
        m = _REQ_LINE.match(line)
        if not m:
            yield _Skipped.REJECTED
            continue
        pin = _REQ_PIN.match(m.group(2) or "")
        component = _component(m.group(1), pin.group(1) if pin else None, None, ecosystem="PyPI")
        yield component if component is not None else _Skipped.REJECTED


class ParsedSbom(NamedTuple):
    """An SBOM parsed into deduplicated components.

    `rejected` counts source entries the parser dropped. `non_packages`
    counts nodes set aside as describing the tree rather than a dependency;
    it is 0 unless the caller asked for the gate's reading. `capped` is True
    when reading stopped because the caller's `max_components` was exceeded:
    `components` then holds one more than the limit, and the counts cover
    only what was read.
    """

    format: str
    components: list[SbomComponent]
    rejected: int
    non_packages: int
    capped: bool


def parse_sbom(
    content: str, *, gate: bool = False, max_components: int | None = None
) -> ParsedSbom:
    """Parse an SBOM into deduplicated components.

    The component cap belongs to the caller: sbom_ingest truncates to the
    one that protects the agent's context, the gate passes `max_components`
    and refuses a document that exceeds it. Reading stops one component past
    that limit, so a document cannot make the parser build far more than
    the caller will accept.

    `gate` selects the SBOM gate's reading of a CycloneDX or SPDX document,
    which has to account for everything the document lists:
    - the CycloneDX root (`metadata.component`) is read as one more node,
      first, and nested `components` are read at every depth, under the
      root too;
    - the document root of either format is the project under examination:
      always set aside and counted, never a component;
    - other nodes that are not dependencies (_is_non_package,
      _is_spdx_non_package) are set aside and counted, not reported as
      components that went unscanned;
    - an entry that is not an object, or has no name, is counted as
      rejected instead of dropped;
    - a `components` / `packages` value that is present and not a list is
      malformed, and an SPDX `externalRefs` that is not a list reads as no
      references;
    - a document carrying both a CycloneDX marker and an SPDX one is
      malformed: read as CycloneDX, its SPDX half would never be opened.
    sbom_ingest leaves it off: for these two formats the tool returns what
    it always has (tests/mcp_server/tools/test_sbom_tool_invariant.py).
    """
    fmt = _detect_format(content)
    entries: Iterator[_Entry]
    if fmt == "cyclonedx":
        payload = json.loads(content)
        # _detect_format answers "cyclonedx" as soon as it sees one of that
        # format's markers, and the tool keeps that reading.
        if gate and ("spdxVersion" in payload or "packages" in payload):
            raise MalformedSbomPayloadError(
                "document carries both CycloneDX and SPDX markers; gate one format at a time"
            )
        entries = _iter_cyclonedx(payload, gate=gate)
    elif fmt == "spdx":
        entries = _iter_spdx(json.loads(content), gate=gate)
    elif fmt == "requirements":
        entries = _iter_requirements(content)
    else:  # pragma: no cover -- _detect_format raises on unknowns
        raise UnsupportedSbomFormatError(f"unhandled format: {fmt}")

    components: list[SbomComponent] = []
    # Exact duplicates are dropped, input order kept. The purl is part of
    # the key: two entries whose versions both failed validation (None)
    # still differ by the version in their purl.
    seen: set[tuple[str, str | None, str | None, str | None]] = set()
    rejected = 0
    non_packages = 0
    capped = False
    for entry in entries:
        if entry is _Skipped.REJECTED:
            rejected += 1
        elif entry is _Skipped.NON_PACKAGE:
            non_packages += 1
        else:
            key = (entry.name.lower(), entry.version, entry.ecosystem, entry.purl)
            if key in seen:
                continue
            seen.add(key)
            components.append(entry)
            if max_components is not None and len(components) > max_components:
                capped = True
                break
    return ParsedSbom(fmt, components, rejected, non_packages, capped)


@declared_tool()
def sbom_ingest(
    content: Annotated[
        str,
        Field(min_length=1, max_length=SBOM_MAX_CONTENT_BYTES),
    ],
) -> SbomComponentList:
    """Parse a CycloneDX / SPDX / requirements.txt SBOM into a typed,
    deduplicated component list.

    Format is autodetected from the payload shape. Returns at most
    SBOM_MAX_COMPONENTS components; `truncated=True` signals that the
    source had more.
    """
    with _tracer.start_as_current_span("tool.sbom_ingest") as span:
        span.set_attribute("tool.name", "sbom_ingest")
        span.set_attribute("sbom.content_length", len(content))
        log.info("sbom_ingest_start", content_length=len(content))

        try:
            fmt, deduped, rejected, _, _ = parse_sbom(content)
        except Exception as exc:
            span.set_attribute("tool.success", False)
            span.record_exception(exc)
            raise

        truncated = len(deduped) > SBOM_MAX_COMPONENTS
        deduped = deduped[:SBOM_MAX_COMPONENTS]
        result = SbomComponentList(
            format=fmt,
            component_count=len(deduped),
            components=deduped,
            truncated=truncated,
            rejected_count=rejected,
        )
        span.set_attribute("tool.success", True)
        span.set_attribute("sbom.format", fmt)
        span.set_attribute("sbom.component_count", len(deduped))
        span.set_attribute("sbom.truncated", truncated)
        # A count only, never the rejected names: they are attacker-chosen.
        span.set_attribute("sbom.rejected_count", rejected)
        log.info(
            "sbom_ingest_done",
            format=fmt,
            count=len(deduped),
            truncated=truncated,
            rejected=rejected,
        )
        return result
