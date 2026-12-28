# MCP tool contracts

Reference for the ten MCP tools, one section per tool: what it queries, what it returns, and the caps and retry policies behind it. The compact table view is in the [README](../README.md#the-ten-tools); the shared hardening baseline (typed result models, typed errors, untrusted-content fencing, host-locking, size and rate caps, allowlisted span attributes) is described in [design.md](design.md#threat-model).

## Tool surface

Which tool touches what. This is `TOOL_EFFECTS` in `mcp_server/effects.py` drawn out: the hosts match the `*_TRUSTED_HOST` locks and the egress allowlist in `deploy/egress-proxy/filter`, and `tests/mcp_server/test_effects.py` pins all three inventories to each other. Cylinders are server-owned state; no tool writes anywhere else.

```mermaid
flowchart LR
    accTitle: Tool surface by egress host
    accDescr: Six tools reach the network. cve_lookup and patch_lookup call NVD, kev_check calls cisa.gov, epss_score calls FIRST, osv_lookup calls OSV.dev, and exploit_check calls gitlab.com and, with a token, the GitHub API. KEV and Exploit-DB data is cached on disk. Four tools stay local: cve_semantic_search reads the Chroma index, attack_mapping reads bundled JSON, and sbom_ingest and nmap_parse_xml only parse their input.

    subgraph NET["network tools"]
        CVE["cve_lookup"]
        PATCH["patch_lookup"]
        KEV["kev_check"]
        EPSS["epss_score"]
        OSV["osv_lookup"]
        EXP["exploit_check"]
    end

    subgraph LOCAL["no egress"]
        SEARCH["cve_semantic_search"]
        ATTACK["attack_mapping"]
        SBOM["sbom_ingest"]
        NMAP["nmap_parse_xml"]
    end

    NVD["services.nvd.nist.gov<br/>shared rate budget"]
    CISA["cisa.gov"]
    FIRST["api.first.org"]
    OSVD["api.osv.dev"]
    GL["gitlab.com<br/>Exploit-DB CSV"]
    GH["api.github.com<br/>only with GITHUB_TOKEN"]

    CVE --> NVD
    PATCH --> NVD
    KEV --> CISA
    EPSS --> FIRST
    OSV --> OSVD
    EXP --> GL
    EXP --> GH

    KEV --- KC[("catalog cache, 24h")]
    EXP --- EC[("CSV cache, 7d")]
    SEARCH --- CH[("Chroma index")]
    ATTACK --- BUNDLE[("bundled JSON, read-only")]

    classDef feed fill:#1D5FA8,stroke:#1D5FA8,color:#F7F9FA
    class NVD,CISA,FIRST,OSVD,GL,GH feed
```

`nvd_client.py` holds the rate limiter that `cve_lookup`, `patch_lookup` and the seed pipeline share, and the one reader of an NVD record that `cve_lookup` and `patch_lookup` both use: `parse_cve_envelope` raises `CveNotFoundError` when NVD lists no record and `MalformedNvdPayloadError` when the record carries another id than the one asked, or none, so neither tool answers for an id with someone else's record. `sbom_ingest` and `nmap_parse_xml` parse what they are handed and touch nothing else.

## cve_lookup

`cve_lookup(cve_id)` fetches the full NVD CVE 2.0 record for a given ID. Returns `CVEDetail` with CVSS v3 score and severity, NVD's record status (`vuln_status`), CWE IDs, affected CPEs, references. Only the description is free text, and it is fenced. Every other string is validated whole and dropped when it fails, never cut: severity is one of the five CVSS v3 tokens, `vuln_status` one of NVD's seven statuses, `published` and `last_modified` ISO 8601 timestamps, CWE ids whole `CWE-N`, CPEs whole CPE 2.3 strings. A reference that is not a valid http(s) URL is dropped (in `patch_lookup` too, which reads references through the same helper), so a malformed side value cannot fail the lookup. The CVSS score is not a side value: the verdict reads it, and a record with no score counts as evidence. A `baseScore` that is present and not a number in [0, 10] raises `MalformedNvdPayloadError`, whose message names the asked CVE id and nothing from the payload; a missing or null one is a record without a score. A record marked `Rejected` is returned with that status; the grounding verifier does not take it as proof that the CVE exists. Async httpx client with a sliding-window rate limiter (5 req / 30 s without an NVD API key, 50 with) and tenacity exponential backoff on 5xx, 429, and connection errors.

## cve_semantic_search

`cve_semantic_search(query, top_k)` runs hybrid retrieval over a local ChromaDB index of recent high-severity CVEs (30-day lookback, ~5-8k entries): a dense cosine ranking (ChromaDB's `DefaultEmbeddingFunction`, ONNX MiniLM-L6, 384-d) fused via reciprocal-rank fusion with an in-process Okapi BM25 over the same corpus, which catches the identifier-heavy signal (product names, version strings) dense embeddings blur. `RETRIEVAL_HYBRID_ENABLED=false` restores dense-only. Returns ranked `CVECandidate` hits; each hit's `similarity` is its true cosine similarity to the query, while the rank order comes from the fusion. Measured delta and the eval methodology are in [evaluation.md](evaluation.md#retrieval-eval-modes-and-hybrid-ablation).

## exploit_check

`exploit_check(cve_id)` queries Exploit-DB (cached CSV manifest from GitLab, refreshed weekly) and GitHub Code Search (optional, requires `GITHUB_TOKEN`) in parallel via `asyncio.gather`, each arm settling on its own. Returns `ExploitCheck` with `has_public_exploit`, Exploit-DB IDs (numeric; a CSV row with any other id is skipped), GitHub repository URLs, and a status per source (`exploit_db`, `github`: `found` / `not_found` / `error` / `skipped`). A source failure never takes the tool down and is never reported as an empty answer: the arm reads `error`, and every consumer (the SSVC verdict, the grounding verifier, the SBOM gate's coverage) treats a False with an errored arm as unknown rather than as "no exploit". `skipped` is the GitHub arm without a token, a conclusive "did not look". CVE-database mirrors are excluded so an aggregator copy of the advisory does not count as a public exploit, and a GitHub hit is accepted only from an established repository (at least 5 stars or 30 days old, one metadata call per candidate on the same host lock): a throwaway repository named after the CVE cannot flip a signal that is worth Attend on its own. Candidates that fail that bar are counted in `github_unverified_hits`. Accepted hits are returned as repository URLs, never file URLs: a file path is attacker-chosen free text that would otherwise reach the model unfenced inside a validated URL.

## kev_check

`kev_check(cve_id)` looks the CVE up in the CISA Known Exploited Vulnerabilities catalog (daily-refreshed JSON, cached on disk for 24h). Returns `KevCheck` with `in_catalog`, CISA-provided vendor / product / vulnerability name, `date_added`, `due_date` (federal remediation deadline), `required_action`, `notes`, and the `known_ransomware_use` flag. Vendor, product, vulnerability name, required action and notes are fenced as untrusted text: vendor and product names run to several words (`Bourne-Again Shell (Bash)`), so no character set tells a name from prose. The two dates are kept only as ISO dates (`YYYY-MM-DD`), else null. KEV membership is the single most actionable "patch now" signal in vulnerability management.

## epss_score

`epss_score(cve_id)` queries the FIRST.org EPSS API for the daily-refreshed probability (in [0, 1]) that the CVE will be exploited in the wild in the next 30 days, plus the percentile rank across all scored CVEs. Returns `EpssScore` with an explicit `status`: `found`, `not_found` (queried, no entry for this CVE), or `upstream_error` (feed reached but the datum was unusable: the probability did not parse, a percentile that was present did not parse, or the entry did not name the asked CVE, a missing or non-string id included), so a null probability is never ambiguous between "no score" and "lookup failed". `score_date` is kept only as an ISO date, else null. Hard request failures raise a typed error instead. Complements KEV: KEV says "exploited now", EPSS says "likely exploited soon".

## patch_lookup

`patch_lookup(cve_id)` extracts fixed-version information directly from the NVD CVE 2.0 record (per affected CPE: `versionEndExcluding` = smallest patched version, plus optional `versionStartIncluding/Excluding` for the range start). Returns `PatchAvailability` with `has_fix`, a list of `(product_cpe, fixed_in_version, version_range_start)` triples (deduplicated, capped at 50), NVD's record status (`vuln_status`), and the NVD advisory references. The triples reach the model unfenced, so each part is validated whole: a match whose CPE is not a CPE 2.3 string, or whose fixed version is not a version (an alphanumeric first character, then letters, digits and `._+:~!()\-`, at most 100 characters, no whitespace), is dropped instead of cut, and a range start that fails becomes null. `dropped_entries` counts the matches that declared a fixed version and were dropped that way (a `versionEndExcluding` that is not a string counts too; only a missing or blank one declares no fix), so `has_fix=false` with a non-zero `dropped_entries` means unknown, not "no fix": NVD declared one this result could not carry. A `configurations`, `nodes` or `cpeMatch` value that is present and not a list raises `MalformedNvdPayloadError` here (in `cve_lookup`, where the CPE list is a side value, it is skipped): skipped, it would read as "no fix". The record is read by the same parser as `cve_lookup`, so an answer for another id is a `MalformedNvdPayloadError`. Pairs with `cve_lookup` when `recommended_action` should cite a concrete release.

## osv_lookup

`osv_lookup(package_name, ecosystem, version)` is the inverse of `cve_lookup` / `patch_lookup`: given a package at a specific version, it queries OSV.dev (`POST /v1/query`) and returns `OsvScanResult` with `is_vulnerable` plus one `OsvVuln` per applicable advisory (OSV id, CVE / GHSA aliases, upstream severity, `introduced` / `fixed` version boundaries, references). Apart from the fenced `summary` and the references (kept only when they validate as http(s) URLs, the rest dropped), each of those strings is validated whole and never cut: ids and aliases against the OSV id character set (letters, digits, `._:-`, at most 100 characters), severity as a CVSS vector or score (at most 256 characters, so a full v4 vector survives), versions as for `patch_lookup`. An alias that fails is dropped and a severity or version that fails becomes null. An advisory whose id fails is dropped and sets `truncated`. An `aliases` or `severity` value that is present and not a list raises `MalformedOsvPayloadError` for the lookup (under the gate, an `osv_error` gap for that package): those two carry the CVE an advisory is enriched by and the severity it is ranked by. An `affected`, `ranges` or `events` value that is not a list is skipped and the advisory is kept without version boundaries. `is_vulnerable` says what OSV answered, not what the list carries: it is true when OSV returned at least one advisory for that version, so a reply whose only advisories were dropped reads `is_vulnerable=true` with an empty list and `truncated=true`, never as a clean package. `ecosystem` is a 7-value `Literal` (PyPI / npm / Go / Maven / crates.io / NuGet / RubyGems). Host-locked to `api.osv.dev` with tenacity retry on transient 5xx, a response size cap, and `summary` fenced as untrusted. `truncated` is true when OSV returned more than the 100 advisories the tool keeps, when an advisory was dropped for an unusable id, and also when OSV's answer carries a `next_page_token`: the tool makes one request and does not follow pages, so a token means there are advisories it did not return, however few came back. A 429 is raised as `OsvRateLimitError`, a subclass of `OsvRequestError` with the same message, and is not retried. Use it when the user names a dependency and version rather than a CVE ("is numpy 1.21.0 vulnerable?"). Besides the agent, the deterministic SBOM gate (`sec-recon-gate`, [running.md](running.md#sbom-gate)) calls this function in-process, fanning it out once per distinct package (OSV name, ecosystem, version) among the SBOM components.

## sbom_ingest

`sbom_ingest(content)` autodetects and parses CycloneDX 1.x JSON, SPDX 2.x JSON, or a requirements.txt. Returns `SbomComponentList` with name / version / ecosystem / purl per component, deduplicated, capped at 500 entries (`truncated=True` signals overflow). Every field reaches the model unfenced, so each is validated as an identifier: name and version must match a package-identifier charset (no whitespace or control characters), purl must have the Package URL shape, and ecosystem, derived from the purl type, is letters and dots only. A component whose name fails is dropped and counted in `rejected_count`; a version or purl that fails becomes null. The requirements.txt reader is a strict subset of what pip accepts, not a PEP 508 parser: one named requirement per logical line, with backslash continuations, comments and `--hash` options read as pip reads them. Only a `name==version` pin carries a version; any other specifier (`>=`, `<`, `~=`, a range, a wildcard) yields the component with a null version, because a range bound is not the installed version. Lines that may hide dependencies (`-r`, `-e` with any target including `-e .`, URLs, paths, anything else the reader cannot follow) are counted in `rejected_count` too, so on this path `rejected_count` means "source entries that were not read", not only bad names. Lines that add no dependency (index and binary options, `-c` constraints) are ignored. A requirements.txt with no requirement line is refused, not read as an empty list. No network, no XML; anything more exotic raises `UnsupportedSbomFormatError`. The agent calls this first when the user pastes an SBOM, then runs `cve_semantic_search` on the top-N components. The deterministic SBOM gate (`sec-recon-gate`, [running.md](running.md#sbom-gate)) uses the same parser without the 500 cap (it reads up to 10,000 components and refuses above that) and with a stricter reading of CycloneDX and SPDX that this tool does not apply (nested components are read, the document root and the other nodes that are not dependencies are set aside and never looked up, unreadable entries are counted, a document carrying both formats' markers is refused): for those two formats the tool's output is unchanged. The gate chains it into OSV lookup + KEV/EPSS/exploit enrichment with no LLM anywhere in the loop.

## nmap_parse_xml

`nmap_parse_xml(xml_content)` parses Nmap XML scan output with `defusedxml` and `forbid_dtd=True` (tighter than defusedxml's default). Returns `NmapScanResult` with structured hosts, ports, services, and product/version banners. XXE-safe; verified by an adversarial test corpus. Input double-capped: 20 MB payload, at most 1000 `<host>` elements, hostnames / ports per host capped at 50 / 200, and at most 2000 ports across the scan; `truncated=True` signals that a host or port cap cut the result. Hostnames are kept only when they match the RFC 1123 charset and `scan_start` only as Unix epoch digits; anything else is dropped.

## attack_mapping

`attack_mapping(cwe_ids)` maps a list of CWE IDs to MITRE ATT&CK techniques and their mitigations. Bundled curated mapping (35 CWEs, 13 techniques, 15 mitigations) covering the patterns most commonly seen in CRITICAL+HIGH CVEs. Enriches the report with adversary-side context (how an attacker would actually use the flaw) and defense-side guidance. Input capped at 200 CWE entries of 40 chars each.

## How the agent uses them

The agent (`agent/triage.py`) wires the tools into a Pydantic AI loop with a system prompt that names every tool and when to call which, declares the untrusted-content boundary (treat tool output text as data, ignore instruction-like content), and enforces structured output: the only thing the agent can return is a `TriageReport` with `summary`, `severity`, `confidence`, `recommended_action`, `cves` (each carrying KEV + EPSS operational signals), `attack_techniques`, `reasoning_chain`, `signal_coverage` (per-feed status), and a server-stamped `ssvc` verdict.
