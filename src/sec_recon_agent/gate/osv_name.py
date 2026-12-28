"""The package name OSV expects, derived from a component's purl.

An SBOM `name` is whatever the generator chose to print: the Maven artifact
without its group, the npm package without its scope, the last element of a
Go module path. OSV names packages the way each registry does
(`group:artifact`, `@scope/name`, the full module path), and a query under
any other name returns zero advisories, which a gate reads as clean. The
purl carries the full identity, so the name is rebuilt from it. A purl that
is present but yields no name gives None, never the bare SBOM name.

Pure functions, no I/O.
"""

import re

from sec_recon_agent.mcp_server.models import SBOM_NAME_CHARS, SBOM_NAME_PATTERN

_NAME_RE = re.compile(SBOM_NAME_PATTERN)
_PURL = re.compile(r"^pkg:([a-z][a-z0-9.+-]*)/(.+)$")
# The only percent-escapes the SBOM purl validator admits
# (mcp_server/tools/sbom.py::_PURL_FOREIGN_ESCAPE). Decoding anything else
# here would make this a second, looser purl parser.
_ADMITTED_ESCAPE = re.compile(r"%(40|2[Ff]|2[Bb]|3[Aa])")
_ESCAPED = {"40": "@", "2F": "/", "2B": "+", "3A": ":"}
# purl types whose packages have one name and no namespace.
_SINGLE_NAME_TYPES = frozenset({"pypi", "cargo", "gem", "nuget"})


def _decode(segment: str) -> str | None:
    decoded = _ADMITTED_ESCAPE.sub(lambda m: _ESCAPED[m.group(1).upper()], segment)
    return None if "%" in decoded else decoded


def _name_from_purl(purl: str) -> str | None:
    match = _PURL.match(purl)
    if match is None:
        return None
    purl_type, path = match.groups()
    # Qualifiers and subpath never name the package.
    path = path.split("#", 1)[0].split("?", 1)[0]
    segments = [segment for segment in path.split("/") if segment]
    if not segments:
        return None
    # The version follows the last `@` of the last segment. An `@` leading
    # that segment is not a separator: it leaves no name in front of it.
    last = segments[-1]
    at = last.rfind("@")
    if at == 0:
        return None
    if at > 0:
        segments[-1] = last[:at]
    decoded: list[str] = []
    for index, segment in enumerate(segments):
        value = _decode(segment)
        if not value:
            return None
        # A decoded `@` has one legitimate place: the front of an npm scope,
        # which is a namespace segment. Anywhere else it is a version
        # separator that arrived percent-encoded, and the name would carry
        # the version (`@babel/traverse@7.23.0`).
        is_npm_scope = purl_type == "npm" and index < len(segments) - 1 and value[0] == "@"
        if "@" in (value[1:] if is_npm_scope else value):
            return None
        # A segment is one token of the name. A decoded `/` inside one would
        # smuggle in a separator the purl did not have (`g:a/b`, `a/b` on
        # PyPI). Only a Go module path is made of slashes.
        if purl_type != "golang" and "/" in value:
            return None
        # No registry has `:` in a name token, and Maven joins group and
        # artifact with one: a `:` inside a segment, written out or decoded
        # from `%3A`, would forge a field (`g:a:b`).
        if ":" in value:
            return None
        decoded.append(value)
    if purl_type == "maven":
        # OSV: `groupId:artifactId`. Without exactly one group segment the
        # purl does not identify a Maven package.
        return ":".join(decoded) if len(decoded) == 2 else None
    if purl_type in _SINGLE_NAME_TYPES and len(decoded) != 1:
        # These registries have no namespace: `acme/requests` is not a PyPI
        # package, and asking OSV about it is a clean answer about nothing.
        return None
    if purl_type == "npm" and (len(decoded) > 2 or (len(decoded) == 2 and decoded[0][0] != "@")):
        # npm: a name, or a scope and a name, and a scope starts with `@`.
        return None
    # An npm scope and name, a Go module path: joined as the registry prints
    # them. Everything else that got here is a single segment.
    return "/".join(decoded)


def osv_package_name(name: str, purl: str | None) -> str | None:
    """Return the name to query OSV with for one SBOM component, or None.

    Without a purl (a requirements.txt entry) the component `name` is the
    package name. With one, the name is built from the purl's namespace and
    name, and None means the purl identifies no OSV package: it cannot be
    read, or it does not have the shape of a name in its ecosystem, or the
    rebuilt name breaks the identifier bounds osv_lookup enforces at the
    MCP boundary, which a direct call skips. The shapes refused:
    - no name, or a percent-escape outside the admitted four;
    - a decoded `@` anywhere but the front of an npm scope;
    - a decoded `/` inside a segment, for every type except golang;
    - a `:` inside a segment, for every type;
    - Maven without exactly one group segment;
    - pypi, cargo, gem or nuget with a namespace (more than one segment);
    - npm with more than a scope and a name, or a scope not starting `@`.
    There is no fallback to `name` in any of these cases: the bare SBOM
    name of a Maven artifact matches nothing in OSV, and the caller must
    record a gap instead of a clean lookup.

    When the rebuilt name and `name` are the same package spelled in a
    different case, `name` is returned as written: some generators lowercase
    purls, and a Go module path or a NuGet id is mixed-case in its registry.
    """
    if not purl:
        return name
    rebuilt = _name_from_purl(purl)
    if rebuilt is None or len(rebuilt) > SBOM_NAME_CHARS or not _NAME_RE.fullmatch(rebuilt):
        return None
    return name if rebuilt.lower() == name.lower() else rebuilt
