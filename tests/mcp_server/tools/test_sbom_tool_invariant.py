"""sbom_ingest reads CycloneDX and SPDX exactly as it did before the gate fixes.

The gate needs a stricter reading of those two formats (nested components,
the document root, set-aside nodes, counted rejections, refused non-lists,
a component limit that stops the parser early). All of it sits behind
parse_sbom(gate=True) and its max_components. What the MCP tool returns is
what the agent is shown, and changing it is a behaviour change on the LLM
path that nobody asked for: this file pins the tool's outcome, exceptions
and their messages included, for a corpus of documents chosen to hit every
one of those rules.

AT_BASE is data, not something to edit by hand. It was produced by running
`_outcome` below with the base commit's sources (126a6f0) first on the
import path, so every value in it is what sbom_ingest did before the change.
The requirements.txt rules are the one deliberate change on the tool path
and are pinned in test_sbom_requirements.py instead.
"""

import hashlib
import json
from typing import Any

import pytest

from sec_recon_agent.mcp_server.tools.sbom import sbom_ingest

_LOG4J = {
    "type": "library",
    "name": "log4j-core",
    "version": "2.14.1",
    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
}
_EXPRESS_REF = {"referenceType": "purl", "referenceLocator": "pkg:npm/express@4.17.1"}
_EXPRESS = {
    "SPDXID": "SPDXRef-Package-npm-express",
    "name": "express",
    "versionInfo": "4.17.1",
    "externalRefs": [_EXPRESS_REF],
}
_LODASH = {"name": "lodash", "versionInfo": "4.17.20"}
# What a `components` / `packages` value can be when it is not a list. The
# tool reads the falsy ones as an empty list and refuses the others.
_NOT_A_LIST = {
    "null": None,
    "empty_object": {},
    "false": False,
    "zero": 0,
    "empty_string": "",
    "true": True,
    "one": 1,
    "string": "oops",
}


def _cdx(*components: Any, **document: Any) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        **document,
        "components": list(components),
    }


def _spdx(*packages: Any, **document: Any) -> dict[str, Any]:
    return {"spdxVersion": "SPDX-2.3", **document, "packages": list(packages)}


def _pkg(index: int) -> dict[str, str]:
    return {"name": f"pkg-{index}", "version": "1.0", "purl": f"pkg:pypi/pkg-{index}@1.0"}


def _with_refs(refs: Any) -> dict[str, Any]:
    return {"name": "x", "versionInfo": "1", "externalRefs": refs}


CORPUS: dict[str, dict[str, Any]] = {
    "cyclonedx_flat": _cdx(
        _LOG4J,
        {"name": "traverse", "version": "7.23.0", "purl": "pkg:npm/%40babel/traverse@7.23.0"},
        {"name": "no-purl", "version": "1.0"},
    ),
    # Nested components: the tool has always read the top level only.
    "cyclonedx_nested": _cdx(
        {
            "name": "app",
            "version": "1.0",
            "purl": "pkg:npm/app@1.0",
            "components": [{**_LOG4J, "components": [{"name": "deep", "version": "3"}]}],
        },
        {"name": "last", "version": "9.0"},
    ),
    # A nested list that is not a list: the gate refuses it, the tool never looks.
    "cyclonedx_nested_components_empty_object": _cdx(
        {"name": "app", "version": "1.0", "components": {}}
    ),
    "cyclonedx_nested_components_string": _cdx(
        {"name": "app", "version": "1.0", "components": "x"}
    ),
    "cyclonedx_nested_components_number": _cdx({"name": "app", "version": "1.0", "components": 5}),
    # Nodes the gate sets aside stay components for the tool.
    "cyclonedx_non_package_nodes": _cdx(
        {"type": "application", "name": "pom.xml"},
        {"type": "file", "name": "/usr/bin/tool"},
        {"type": "file", "name": "My App/pom.xml"},
        {"type": "operating-system", "name": "debian", "version": "12"},
        {"type": "application", "name": "svc", "version": "1.4.0"},
        {"type": "file", "name": "tool", "purl": "pkg:pypi/tool@1.0"},
    ),
    # The document root: read by the gate, never by the tool.
    "cyclonedx_metadata_component": _cdx(
        {"name": "requests", "version": "2.32.0", "purl": "pkg:pypi/requests@2.32.0"},
        metadata={"component": {"type": "application", "name": ".", "components": [_LOG4J]}},
    ),
    "cyclonedx_metadata_component_with_purl": _cdx(
        metadata={
            "component": {
                "type": "application",
                "name": "demo-service",
                "version": "1.0.0",
                "purl": "pkg:maven/com.example/demo-service@1.0.0",
            }
        },
    ),
    "cyclonedx_metadata_not_an_object": _cdx(_LOG4J, metadata="oops"),
    # Entries the gate counts as rejected are dropped uncounted by the tool.
    "cyclonedx_unreadable_entries": _cdx(
        "not an object",
        5,
        None,
        {"version": "1.0"},
        {"name": "", "version": "1.0"},
        {"name": 7, "version": "1.0"},
        {"name": "", "version": "2.14.1", "purl": _LOG4J["purl"]},
        {"name": "requests", "version": "2.32.0", "purl": "pkg:pypi/requests@2.32.0"},
    ),
    "cyclonedx_bad_fields_and_duplicates": _cdx(
        {"name": "not a package name", "version": "1.0"},
        {"name": "dup", "version": "1.0"},
        {"name": "DUP", "version": "1.0"},
        {"name": "bad-version", "version": "1.0 beta"},
        {"name": "bad-purl", "version": "1.0", "purl": "pkg:npm/x@1 trailing prose"},
        {"name": "escaped", "version": "1.0", "purl": "pkg:npm/a%20b@1.0"},
        {"name": "qualified", "version": "1.0", "purl": "pkg:maven/g/a@1.0?type=jar#sub"},
    ),
    "cyclonedx_type_not_a_string": _cdx({"name": "x", "version": "1", "type": ["file"]}),
    # Past the 500 cut. The tool parses everything and then truncates: an
    # entry rejected after the cut still counts. Reading only up to the cut
    # (what parse_sbom's max_components would do) loses it.
    "cyclonedx_502_components_then_a_rejected_entry": _cdx(
        *(_pkg(i) for i in range(502)), {"name": "a b", "version": "1"}
    ),
    # 600 entries, 500 distinct: 100 duplicates sit across position 500, and
    # the last 25 distinct ones come after them. Not truncated.
    "cyclonedx_600_entries_with_duplicates_across_the_cut": _cdx(
        *(_pkg(i) for i in range(475)),
        *(_pkg(i) for i in range(100)),
        *(_pkg(i) for i in range(475, 500)),
    ),
    "cyclonedx_no_components_key": {"bomFormat": "CycloneDX"},
    **{
        f"cyclonedx_components_{label}": {"bomFormat": "CycloneDX", "components": value}
        for label, value in _NOT_A_LIST.items()
    },
    "spdx_flat": _spdx(_EXPRESS, _LODASH),
    # A document root and non-dependency purposes: components for the tool.
    "spdx_root_and_purposes": _spdx(
        {"SPDXID": "SPDXRef-DocumentRoot-Directory-.", "name": "."},
        {"SPDXID": "SPDXRef-f", "name": "a-file", "primaryPackagePurpose": "FILE"},
        {"SPDXID": "SPDXRef-o", "name": "debian", "primaryPackagePurpose": "OPERATING-SYSTEM"},
        {"SPDXID": "SPDXRef-c", "name": "image", "primaryPackagePurpose": "CONTAINER"},
        {"SPDXID": "SPDXRef-a", "name": "pom.xml", "primaryPackagePurpose": "APPLICATION"},
        _EXPRESS,
        documentDescribes=["SPDXRef-DocumentRoot-Directory-."],
        relationships=[
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-DocumentRoot-Directory-.",
            }
        ],
    ),
    "spdx_unreadable_entries": _spdx(
        "not an object",
        None,
        {"versionInfo": "1.0"},
        {"name": "", "versionInfo": "1.0"},
        {"name": "requests", "versionInfo": "2.32.0"},
    ),
    "spdx_no_packages_key": {"spdxVersion": "SPDX-2.3"},
    **{
        f"spdx_packages_{label}": {"spdxVersion": "SPDX-2.3", "packages": value}
        for label, value in _NOT_A_LIST.items()
    },
    # externalRefs in every shape the tool has ever been handed. It takes the
    # first purl-typed reference whose locator is a string, valid or not.
    "spdx_external_refs_null": _spdx(_with_refs(None)),
    "spdx_external_refs_string": _spdx(_with_refs("pkg:npm/x@1")),
    "spdx_external_refs_object": _spdx(
        _with_refs({"referenceType": "purl", "referenceLocator": "pkg:npm/x@1"})
    ),
    "spdx_external_refs_list_of_non_objects": _spdx(_with_refs(["pkg:npm/x@1", 5, None])),
    "spdx_external_refs_invalid_purl_before_a_valid_one": _spdx(
        _with_refs([{"referenceType": "purl", "referenceLocator": "not a purl"}, _EXPRESS_REF])
    ),
    "spdx_external_refs_non_string_locator_before_a_valid_one": _spdx(
        _with_refs([{"referenceType": "purl", "referenceLocator": 5}, _EXPRESS_REF])
    ),
    # At base a number here escapes the tool as a TypeError. The gate reads it
    # as "no references"; the tool path is left exactly as it was, alone and
    # after packages that parsed.
    "spdx_external_refs_number": _spdx(_with_refs(5)),
    "spdx_external_refs_number_after_valid_packages": _spdx(_EXPRESS, _LODASH, _with_refs(5)),
    # Both formats' markers in one document: the tool reads it as CycloneDX
    # and never opens `packages`. The gate refuses it.
    "both_markers_spdx_version_and_components": {
        "spdxVersion": "SPDX-2.3",
        "components": [{"name": "requests", "version": "2.32.0"}],
        "packages": [_EXPRESS],
    },
    "both_markers_bom_format_and_packages": {"bomFormat": "CycloneDX", "packages": [_EXPRESS]},
}

# Above this many components the outcome is pinned by counts and a digest of
# the component list instead of the list itself.
_INLINE_LIMIT = 20


def _outcome(document: dict[str, Any]) -> dict[str, Any]:
    """What sbom_ingest does with one document, in a form that can be pinned."""
    try:
        result = sbom_ingest(json.dumps(document)).model_dump(mode="json")
    except Exception as exc:
        return {"raises": [type(exc).__name__, str(exc)]}
    if len(result["components"]) <= _INLINE_LIMIT:
        return {"returns": result}
    components = json.dumps(result.pop("components"), sort_keys=True, separators=(",", ":"))
    return {
        "returns": result,
        "components_sha256": hashlib.sha256(components.encode()).hexdigest(),
    }


# BEGIN AT_BASE (generated from the base commit, see the module docstring)
AT_BASE: dict[str, dict[str, Any]] = {
    "cyclonedx_flat": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 3,
            "components": [
                {
                    "name": "log4j-core",
                    "version": "2.14.1",
                    "ecosystem": "Maven",
                    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                },
                {
                    "name": "traverse",
                    "version": "7.23.0",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/%40babel/traverse@7.23.0",
                },
                {"name": "no-purl", "version": "1.0", "ecosystem": None, "purl": None},
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_nested": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 2,
            "components": [
                {"name": "app", "version": "1.0", "ecosystem": "npm", "purl": "pkg:npm/app@1.0"},
                {"name": "last", "version": "9.0", "ecosystem": None, "purl": None},
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_nested_components_empty_object": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 1,
            "components": [{"name": "app", "version": "1.0", "ecosystem": None, "purl": None}],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_nested_components_string": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 1,
            "components": [{"name": "app", "version": "1.0", "ecosystem": None, "purl": None}],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_nested_components_number": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 1,
            "components": [{"name": "app", "version": "1.0", "ecosystem": None, "purl": None}],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_non_package_nodes": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 5,
            "components": [
                {"name": "pom.xml", "version": None, "ecosystem": None, "purl": None},
                {"name": "/usr/bin/tool", "version": None, "ecosystem": None, "purl": None},
                {"name": "debian", "version": "12", "ecosystem": None, "purl": None},
                {"name": "svc", "version": "1.4.0", "ecosystem": None, "purl": None},
                {"name": "tool", "version": None, "ecosystem": "PyPI", "purl": "pkg:pypi/tool@1.0"},
            ],
            "truncated": False,
            "rejected_count": 1,
        }
    },
    "cyclonedx_metadata_component": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 1,
            "components": [
                {
                    "name": "requests",
                    "version": "2.32.0",
                    "ecosystem": "PyPI",
                    "purl": "pkg:pypi/requests@2.32.0",
                }
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_metadata_component_with_purl": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_metadata_not_an_object": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 1,
            "components": [
                {
                    "name": "log4j-core",
                    "version": "2.14.1",
                    "ecosystem": "Maven",
                    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                }
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_unreadable_entries": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 1,
            "components": [
                {
                    "name": "requests",
                    "version": "2.32.0",
                    "ecosystem": "PyPI",
                    "purl": "pkg:pypi/requests@2.32.0",
                }
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_bad_fields_and_duplicates": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 5,
            "components": [
                {"name": "dup", "version": "1.0", "ecosystem": None, "purl": None},
                {"name": "bad-version", "version": None, "ecosystem": None, "purl": None},
                {"name": "bad-purl", "version": "1.0", "ecosystem": None, "purl": None},
                {"name": "escaped", "version": "1.0", "ecosystem": None, "purl": None},
                {
                    "name": "qualified",
                    "version": "1.0",
                    "ecosystem": "Maven",
                    "purl": "pkg:maven/g/a@1.0",
                },
            ],
            "truncated": False,
            "rejected_count": 1,
        }
    },
    "cyclonedx_type_not_a_string": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 1,
            "components": [{"name": "x", "version": "1", "ecosystem": None, "purl": None}],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_502_components_then_a_rejected_entry": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 500,
            "truncated": True,
            "rejected_count": 1,
        },
        "components_sha256": "985c6181b683694fa2b8a7d552bb906aeb5b75b01a86dcdb818306dc27ea0853",
    },
    "cyclonedx_600_entries_with_duplicates_across_the_cut": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 500,
            "truncated": False,
            "rejected_count": 0,
        },
        "components_sha256": "985c6181b683694fa2b8a7d552bb906aeb5b75b01a86dcdb818306dc27ea0853",
    },
    "cyclonedx_no_components_key": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_components_null": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_components_empty_object": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_components_false": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_components_zero": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_components_empty_string": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "cyclonedx_components_true": {
        "raises": ["MalformedSbomPayloadError", "CycloneDX 'components' must be a list"]
    },
    "cyclonedx_components_one": {
        "raises": ["MalformedSbomPayloadError", "CycloneDX 'components' must be a list"]
    },
    "cyclonedx_components_string": {
        "raises": ["MalformedSbomPayloadError", "CycloneDX 'components' must be a list"]
    },
    "spdx_flat": {
        "returns": {
            "format": "spdx",
            "component_count": 2,
            "components": [
                {
                    "name": "express",
                    "version": "4.17.1",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/express@4.17.1",
                },
                {"name": "lodash", "version": "4.17.20", "ecosystem": None, "purl": None},
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_root_and_purposes": {
        "returns": {
            "format": "spdx",
            "component_count": 6,
            "components": [
                {"name": ".", "version": None, "ecosystem": None, "purl": None},
                {"name": "a-file", "version": None, "ecosystem": None, "purl": None},
                {"name": "debian", "version": None, "ecosystem": None, "purl": None},
                {"name": "image", "version": None, "ecosystem": None, "purl": None},
                {"name": "pom.xml", "version": None, "ecosystem": None, "purl": None},
                {
                    "name": "express",
                    "version": "4.17.1",
                    "ecosystem": "npm",
                    "purl": "pkg:npm/express@4.17.1",
                },
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_unreadable_entries": {
        "returns": {
            "format": "spdx",
            "component_count": 1,
            "components": [
                {"name": "requests", "version": "2.32.0", "ecosystem": None, "purl": None}
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_no_packages_key": {
        "returns": {
            "format": "spdx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_packages_null": {
        "returns": {
            "format": "spdx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_packages_empty_object": {
        "returns": {
            "format": "spdx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_packages_false": {
        "returns": {
            "format": "spdx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_packages_zero": {
        "returns": {
            "format": "spdx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_packages_empty_string": {
        "returns": {
            "format": "spdx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_packages_true": {
        "raises": ["MalformedSbomPayloadError", "SPDX 'packages' must be a list"]
    },
    "spdx_packages_one": {
        "raises": ["MalformedSbomPayloadError", "SPDX 'packages' must be a list"]
    },
    "spdx_packages_string": {
        "raises": ["MalformedSbomPayloadError", "SPDX 'packages' must be a list"]
    },
    "spdx_external_refs_null": {
        "returns": {
            "format": "spdx",
            "component_count": 1,
            "components": [{"name": "x", "version": "1", "ecosystem": None, "purl": None}],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_external_refs_string": {
        "returns": {
            "format": "spdx",
            "component_count": 1,
            "components": [{"name": "x", "version": "1", "ecosystem": None, "purl": None}],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_external_refs_object": {
        "returns": {
            "format": "spdx",
            "component_count": 1,
            "components": [{"name": "x", "version": "1", "ecosystem": None, "purl": None}],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_external_refs_list_of_non_objects": {
        "returns": {
            "format": "spdx",
            "component_count": 1,
            "components": [{"name": "x", "version": "1", "ecosystem": None, "purl": None}],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_external_refs_invalid_purl_before_a_valid_one": {
        "returns": {
            "format": "spdx",
            "component_count": 1,
            "components": [{"name": "x", "version": "1", "ecosystem": None, "purl": None}],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_external_refs_non_string_locator_before_a_valid_one": {
        "returns": {
            "format": "spdx",
            "component_count": 1,
            "components": [
                {"name": "x", "version": "1", "ecosystem": "npm", "purl": "pkg:npm/express@4.17.1"}
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "spdx_external_refs_number": {"raises": ["TypeError", "'int' object is not iterable"]},
    "spdx_external_refs_number_after_valid_packages": {
        "raises": ["TypeError", "'int' object is not iterable"]
    },
    "both_markers_spdx_version_and_components": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 1,
            "components": [
                {"name": "requests", "version": "2.32.0", "ecosystem": None, "purl": None}
            ],
            "truncated": False,
            "rejected_count": 0,
        }
    },
    "both_markers_bom_format_and_packages": {
        "returns": {
            "format": "cyclonedx",
            "component_count": 0,
            "components": [],
            "truncated": False,
            "rejected_count": 0,
        }
    },
}
# END AT_BASE


def test_corpus_and_pinned_results_cover_the_same_documents() -> None:
    assert CORPUS.keys() == AT_BASE.keys()


@pytest.mark.parametrize("label", sorted(CORPUS))
def test_tool_output_for_cyclonedx_and_spdx_is_unchanged_from_base(label: str) -> None:
    assert _outcome(CORPUS[label]) == AT_BASE[label]
