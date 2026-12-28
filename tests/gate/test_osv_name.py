"""The OSV package name derived from a component's purl.

OSV names a package the way its registry does, which is rarely the bare
SBOM `name`: a wrong name returns zero advisories, and zero advisories is
a passing gate.
"""

import pytest

from sec_recon_agent.gate.osv_name import osv_package_name


@pytest.mark.parametrize(
    ("name", "purl", "expected"),
    [
        # Maven: OSV wants `group:artifact`, the SBOM name is the artifact.
        (
            "log4j-core",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "org.apache.logging.log4j:log4j-core",
        ),
        # npm: the scope is part of the name, percent-encoded or not.
        ("traverse", "pkg:npm/%40babel/traverse@7.23.0", "@babel/traverse"),
        ("traverse", "pkg:npm/@babel/traverse@7.23.0", "@babel/traverse"),
        ("lodash", "pkg:npm/lodash@4.17.21", "lodash"),
        # Go: the full module path.
        ("gin", "pkg:golang/github.com/gin-gonic/gin@v1.9.0", "github.com/gin-gonic/gin"),
        ("gin", "pkg:golang/github.com%2Fgin-gonic%2Fgin@v1.9.0", "github.com/gin-gonic/gin"),
        ("stdlib", "pkg:golang/stdlib@1.21.0", "stdlib"),
        # Single-segment ecosystems: the purl name.
        ("DRF", "pkg:pypi/djangorestframework@3.14.0", "djangorestframework"),
        ("serde", "pkg:cargo/serde@1.0.0", "serde"),
        ("rails", "pkg:gem/rails@7.0.0", "rails"),
        ("Newtonsoft.Json", "pkg:nuget/Newtonsoft.Json@13.0.1", "Newtonsoft.Json"),
    ],
)
def test_name_comes_from_the_purl(name: str, purl: str, expected: str) -> None:
    assert osv_package_name(name, purl) == expected


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:maven/org.apache.logging.log4j/log4j-core",  # no version
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar",  # qualifiers
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1#subpath",
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1%2Bbuild",  # escape in version
    ],
)
def test_version_qualifiers_and_subpath_never_reach_the_name(purl: str) -> None:
    assert osv_package_name("log4j-core", purl) == "org.apache.logging.log4j:log4j-core"


@pytest.mark.parametrize("purl", [None, ""])
def test_component_without_a_purl_is_queried_under_its_name(purl: str | None) -> None:
    # requirements.txt entries have no purl: the name is the PyPI name.
    assert osv_package_name("log4j-core", purl) == "log4j-core"


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:maven/log4j-core@2.14.1",  # Maven without a group
        "pkg:maven/a/b/log4j-core@2.14.1",  # Maven with two namespace segments
        "pkg:npm/@1.0.0",  # version with no name
        "pkg:npm/",
        "not-a-purl",
    ],
)
def test_purl_that_names_no_package_gives_no_name(purl: str) -> None:
    # Never the bare SBOM name: `log4j-core` under Maven matches nothing in
    # OSV, and nothing found reads as clean.
    assert osv_package_name("log4j-core", purl) is None


def test_rebuilt_name_is_held_to_the_bounds_of_the_lookup_tool() -> None:
    # osv_lookup's name bound only applies at the MCP boundary; the gate
    # calls the function directly, so the bound is enforced here.
    assert osv_package_name("x", f"pkg:npm/{'a' * 200}@1.0.0") == "a" * 200
    assert osv_package_name("x", f"pkg:npm/{'a' * 201}@1.0.0") is None
    assert osv_package_name("x", f"pkg:maven/{'g' * 150}/{'a' * 60}@1.0") is None


def test_rebuilt_name_outside_the_identifier_charset_gives_no_name() -> None:
    # `!` is legal in a purl and not in a package name.
    assert osv_package_name("x", "pkg:npm/a!b@1.0.0") is None


@pytest.mark.parametrize(
    ("escape", "decoded"),
    [("%2F", "/"), ("%2f", "/"), ("%2B", "+"), ("%2b", "+")],
)
def test_admitted_escapes_are_decoded(escape: str, decoded: str) -> None:
    # `/` is how a Go module path is written; `%2B` is decoded because the
    # purl validator admits it. `%40` decodes only at the front of an npm
    # scope (`pkg:npm/%40babel/traverse` above); `%3A` never names a package.
    assert osv_package_name("x", f"pkg:golang/a{escape}b@v1.0.0") == f"a{decoded}b"


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:maven/g%3Aa/b@1",
        "pkg:maven/g/a%3ab@1",
        "pkg:maven/g:a/b@1",
        "pkg:golang/a%3Ab@v1.0.0",
        "pkg:npm/a%3Ab@1.0.0",
        "pkg:pypi/a%3Ab@1.0",
    ],
)
def test_colon_inside_a_segment_gives_no_name(purl: str) -> None:
    # No registry has `:` in a name token. Maven's own `:` joins group and
    # artifact, so one inside a segment would forge a third field (`g:a:b`).
    assert osv_package_name("x", purl) is None


@pytest.mark.parametrize(
    "purl",
    [
        # One name, no namespace: a second segment names nothing there.
        "pkg:pypi/acme/requests@2.0.0",
        "pkg:cargo/acme/serde@1.0.0",
        "pkg:gem/acme/rails@7.0.0",
        "pkg:nuget/acme/Newtonsoft.Json@13.0.1",
        # npm: at most a scope and a name, and a scope starts with `@`.
        "pkg:npm/a/b/c@1",
        "pkg:npm/%40a/b/c@1",
        "pkg:npm/a/b@1",
    ],
)
def test_namespace_the_ecosystem_does_not_have_gives_no_name(purl: str) -> None:
    # `acme/requests` on PyPI matches nothing in OSV: a clean lookup of a
    # package that does not exist.
    assert osv_package_name("x", purl) is None


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:pypi/a%2Fb@1.0",
        "pkg:npm/a%2Fb@1.0.0",
        "pkg:npm/%40scope/a%2Fb@1.0.0",
        "pkg:cargo/a%2Fb@1.0",
        "pkg:gem/a%2Fb@1.0",
        "pkg:nuget/a%2Fb@1.0",
        "pkg:maven/g/a%2Fb@1",
    ],
)
def test_decoded_slash_outside_a_go_module_path_gives_no_name(purl: str) -> None:
    assert osv_package_name("x", purl) is None


@pytest.mark.parametrize("escape", ["%20", "%0A", "%25", "%2540", "%", "%4", "%zz"])
def test_any_other_escape_gives_no_name(escape: str) -> None:
    # The SBOM purl validator admits four escapes; anything else is not an
    # identifier, and decoding it here would be a second, looser parser.
    assert osv_package_name("safe-name", f"pkg:npm/a{escape}b@1.0.0") is None


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:npm/%40babel/traverse%407.23.0",  # the version separator, percent-encoded
        "pkg:npm/trav%40erse@7.23.0",
        "pkg:npm/%40babel/%40traverse@7.23.0",  # a second scope
        "pkg:npm/%40ba%40bel/traverse@7.23.0",
        "pkg:npm/%40babel%2Ftraverse@7.23.0",  # scope and name in one segment
        "pkg:pypi/req%40uests@2.0",
        "pkg:golang/github.com/gin-gonic/gin%40v1.9.0",
        "pkg:maven/org.apache%40x/log4j-core@2.14.1",
    ],
)
def test_decoded_at_sign_outside_an_npm_scope_gives_no_name(purl: str) -> None:
    # `@babel/traverse@7.23.0` is not a package: OSV would answer with no
    # advisories and the component would count as scanned.
    assert osv_package_name("x", purl) is None


@pytest.mark.parametrize("purl", ["pkg:maven/g/a%2Fb@1", "pkg:maven/g%2Fh/a@1"])
def test_decoded_slash_in_a_maven_segment_gives_no_name(purl: str) -> None:
    # Group and artifact are single tokens; `g:a/b` names nothing.
    assert osv_package_name("a", purl) is None


@pytest.mark.parametrize(
    ("name", "purl"),
    [
        # Go module paths and NuGet ids are mixed-case; some generators
        # lowercase the purl. The SBOM name is the spelling to query.
        ("github.com/BurntSushi/toml", "pkg:golang/github.com/burntsushi/toml@v0.3.0"),
        ("Newtonsoft.Json", "pkg:nuget/newtonsoft.json@13.0.1"),
        ("Django", "pkg:pypi/django@4.2"),
    ],
)
def test_name_as_written_wins_when_it_differs_from_the_purl_only_by_case(
    name: str, purl: str
) -> None:
    assert osv_package_name(name, purl) == name


def test_case_rule_does_not_bring_back_the_bare_artifact_name() -> None:
    # Same letters or not, the Maven artifact alone is never the OSV name.
    assert (
        osv_package_name("Log4j-Core", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
        == "org.apache.logging.log4j:log4j-core"
    )
