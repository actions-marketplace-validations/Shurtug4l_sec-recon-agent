# sec-recon-agent

[![backend](https://github.com/Shurtug4l/sec-recon-agent/actions/workflows/ci-backend.yml/badge.svg)](https://github.com/Shurtug4l/sec-recon-agent/actions/workflows/ci-backend.yml)
[![frontend](https://github.com/Shurtug4l/sec-recon-agent/actions/workflows/ci-frontend.yml/badge.svg)](https://github.com/Shurtug4l/sec-recon-agent/actions/workflows/ci-frontend.yml)
[![sbom-gate](https://github.com/Shurtug4l/sec-recon-agent/actions/workflows/ci-sbom-gate.yml/badge.svg)](https://github.com/Shurtug4l/sec-recon-agent/actions/workflows/ci-sbom-gate.yml)
[![release](https://img.shields.io/github/v/release/Shurtug4l/sec-recon-agent)](https://github.com/Shurtug4l/sec-recon-agent/releases/latest)
[![license](https://img.shields.io/badge/license-MIT-green)](#license)
[![live demo](https://img.shields.io/badge/demo-live-22d3ee)](https://shurtug4l.github.io/sec-recon-agent/)

sec-recon-agent tells you how urgently a vulnerability needs fixing, and shows the evidence behind the answer. The repository ships two tools on one typed tool chain:

- **An SBOM gate for CI.** `sec-recon-gate`, also packaged as a GitHub Action, reads an SBOM, looks up each versioned package in a supported ecosystem on OSV.dev, enriches each CVE with CISA KEV, FIRST EPSS and public-exploit signals, and returns an exit code. It runs without an LLM.
- **A triage agent.** A Pydantic AI agent behind a Next.js UI takes a CVE ID, a product version, a fuzzy description, raw Nmap XML or an SBOM. It calls ten typed tools on a custom Model Context Protocol (MCP) server and returns a schema-validated `TriageReport`.

Both prioritize with SSVC (Stakeholder-Specific Vulnerability Categorization, CISA's decision framework): **Act / Attend / Track\* / Track**. Code computes the verdict from what the feeds returned. In the agent it is stamped over whatever the model wrote, and a signal no feed returned falls back to the model's report and is named as unverified. The model writes the prose around the verdict.

![A triage report for CVE-2021-44228 (Log4Shell): the SSVC verdict Act with its rule, the grounding badge 11/11, the summary, the recommended action, per-feed signal coverage and the CVE card with KEV, ransomware and EPSS signals](docs/assets/triage_report.png)

**[Try the live demo](https://shurtug4l.github.io/sec-recon-agent/).** It replays real captured triages across the four SSVC outcomes in the browser, with no API key and no backend.

## Gate an SBOM in CI

```yaml
permissions:
  contents: read
  security-events: write # SARIF upload

steps:
  - uses: actions/checkout@v7
  - uses: anchore/sbom-action@v0.24.0
    with: { path: ., format: cyclonedx-json, output-file: sbom.cdx.json, upload-artifact: false }
  - uses: Shurtug4l/sec-recon-agent@v0.1.6
    with:
      sbom-path: sbom.cdx.json
      fail-on: act # act | attend | track-star | never
      # github-token: ${{ github.token }} # optional: adds GitHub exploit search (see below)
```

The action installs the gate from its own `uv.lock` with `--require-hashes`, so pinning the action pins the gate and its dependency tree. The snippet uses the tag for readability; a tag can be moved, so pin the commit SHA for an immutable reference. In a private repository, add `actions: read` to `permissions`; without GitHub Code Security, set `upload-sarif: false` and use the `sarif-path` output. The gate accepts CycloneDX 1.x JSON, SPDX 2.x JSON and `requirements.txt` (`name==version` pins); XML and tag-value SBOMs exit `2`. It writes a JSON report, SARIF 2.1.0 for the Security tab and, when a finding carries a package identity, OpenVEX.

| Exit code | Meaning |
|---|---|
| `0` | Passed: no finding at or above `fail-on` (default `act`). |
| `1` | Policy failure: a finding at or above `fail-on`, or any coverage gap under `strict: true` (`--strict` on the CLI). |
| `2` | The gate reached no verdict. |

Exit `2` covers an unreadable or unusable SBOM, more than 10,000 components, a document that listed something of which nothing was scanned, OSV unreachable or refusing every lookup, the KEV catalog unreachable, bad usage (an unknown `fail-on` or `strict` value), and a crash. OSV lookups cover PyPI, npm, Go, Maven, crates.io, NuGet and RubyGems, so a container image SBOM made only of deb, apk or rpm packages exits `2`. One input passes with nothing scanned: a CycloneDX or SPDX document that lists nothing at all. An EPSS or exploit-feed failure is a coverage gap on that finding.

Without `strict` a partially scanned document passes. The summary line gives the gap total and counts the skipped components per reason. The JSON report lists each skipped component with its reason and each finding's feed coverage, and counts rejected entries and truncated advisory lists. `github-token` adds GitHub code search to the exploit check. The Actions token is rate-limited there, so those lookups can error, count as gaps and, under `strict`, fail the gate; the snippet leaves the line commented out. This repository's own scan, which runs without the token, printed on `main` on 2026-12-02:

```
gate PASS (fail-on act): 4 findings across 396/416 components; SSVC Attend; skipped: no_ecosystem=2, unsupported_ecosystem=18; coverage gaps: 20
```

The same gate runs from a clone of this repository, after `uv sync`:

```bash
uv run sec-recon-gate sbom.json --sarif gate.sarif --openvex gate.vex.json --report gate.json
uv run sec-recon-gate requirements.txt --fail-on attend --strict
```

Upgrade from v0.1.5 or earlier: v0.1.6 fixes three issues that affect every earlier release.

- The gate and the action's install step took feed caches, `.env` and uv configuration from the scanned checkout, so a pull request could steer the verdict or run code in the step ([#321](https://github.com/Shurtug4l/sec-recon-agent/pull/321)).
- The install fetched the build backend from PyPI with no hash ([#323](https://github.com/Shurtug4l/sec-recon-agent/pull/323)).
- An omitted `github-token` reached the gate as a blank token, so the exploit lookup errored on every finding where it should read `degraded`. This repository's own scan printed `SSVC Track*` and 24 gaps at v0.1.5: the errors hid the public exploit that makes one finding Attend ([#315](https://github.com/Shurtug4l/sec-recon-agent/issues/315)).

Known limit at v0.1.6: the gate is checked against syft CycloneDX output (this repository's own scan) and hand-written fixtures; Trivy and cdxgen CycloneDX output and syft SPDX output are not yet verified. The full contract, including what changed from v0.1.4 and v0.1.5 and a workaround for pinned older tags, is in [docs/running.md](docs/running.md#sbom-gate).

## Run the triage agent

```bash
git clone https://github.com/Shurtug4l/sec-recon-agent.git
cd sec-recon-agent
cp .env.example .env       # set ANTHROPIC_API_KEY

make build                 # multi-stage uv + node builds
make seed                  # one-shot: pull recent CRITICAL+HIGH CVEs into ChromaDB (~5-8k, 30-day window)
make up                    # start mcp-server + agent-api + frontend
make ui                    # opens http://localhost:3000
```

Three services start, bound to localhost only: `:3000` (Next.js frontend), `:8000` (agent API, FastAPI + SSE), `:8001` (MCP server, FastMCP). A one-off query from the shell:

```bash
make triage Q="Apache 2.4.49 on port 80. Risk?"
# or: curl -N -X POST http://localhost:8000/v1/triage \
#       -H "Content-Type: application/json" -d '{"query": "Apache 2.4.49 on port 80. Risk?"}'
```

Tagged releases publish multi-arch images on GHCR with BuildKit provenance and SBOM attestations: [docs/running.md](docs/running.md#prebuilt-images-ghcr). The same document covers the no-Docker development path, API authentication, rate limiting and MCP transport auth.

The report carries severity, exploit availability, KEV / EPSS / ransomware signals, the SSVC verdict, a recommended action with the fixed version when one exists, and the reasoning chain. A KEV, exploit, EPSS or CVSS signal the verdict had to take from the report because no tool returned it is named in `unverified_signals` (empty under `basis: report`, where every signal is the report's).

## How the verdict is computed

The verdict is a pure server-side function (`agent/ssvc.py`) of the signals read from the tool returns captured in the run's trajectory. It reads each signal from the tool returns where one exists. The report contributes the list of CVEs to assess and, for a signal no tool returned, its value. A CVE the tools flagged at Attend or above, or at Track* on EPSS, counts even when the report leaves it out. The same tool returns and the same report give the same verdict. Where a signal has no usable tool evidence (a feed the model never called, or one that failed), the verdict falls back to the report for that signal and records it (`basis: mixed`, each fallback named in `unverified_signals`); with no trajectory at all it is stamped `basis: report`.

The same tool returns take two paths. One goes through the model and comes out as prose; the other bypasses it and comes out as the verdict. Purple is the model, green is deterministic code.

```mermaid
flowchart TD
    accTitle: Who decides what
    accDescr: Tool returns reach the model, which writes a draft report validated by the schema. The same returns are captured as the trajectory, which feeds the SSVC verdict and the grounding check directly. Both results are stamped onto the report, overwriting anything the model wrote, and the final report is sealed into the audit trail.

    T(["tool returns"]) --> M["LLM<br/>writes the draft report"]
    T --> R["trajectory<br/>captured from the run"]
    M --> S["TriageReport schema"]
    R --> V["SSVC verdict<br/>agent/ssvc.py"]
    R --> G["grounding check<br/>agent/grounding.py"]
    S -.->|"which CVEs, plus any signal<br/>with no tool evidence"| V
    S -->|"claims to verify"| G
    S --> F["final report<br/>verdict + grounding stamped"]
    V --> F
    G --> F
    F --> A["audit row, hash chain"]

    classDef model fill:#6D3FB5,stroke:#6D3FB5,color:#F7F9FA
    classDef code fill:#0F766E,stroke:#0F766E,color:#F7F9FA
    class M model
    class S,R,V,G,F,A code
```

The rules, per CVE, most urgent first. The gate applies the same ladder to each finding.

```mermaid
flowchart TD
    accTitle: SSVC decision ladder
    accDescr: Eight rules evaluated in order for one CVE. Known ransomware use, KEV membership, or a public exploit with high EPSS give Act. A public exploit or high EPSS alone gives Attend. EPSS at or above 0.10, or critical or high CVSS, gives Track star. Anything else gives Track.

    S(["signals for one CVE:<br/>KEV - ransomware - public exploit - EPSS - CVSS"]) --> Q1{"known<br/>ransomware use?"}
    Q1 -->|yes| A1["Act<br/>ransomware"]
    Q1 -->|no| Q2{"in CISA KEV?"}
    Q2 -->|yes| A2["Act<br/>kev-active-exploitation"]
    Q2 -->|no| Q3{"public exploit<br/>AND high EPSS?"}
    Q3 -->|yes| A3["Act<br/>public-exploit+high-epss"]
    Q3 -->|no| Q4{"public exploit?"}
    Q4 -->|yes| B1["Attend<br/>public-exploit"]
    Q4 -->|no| Q5{"high EPSS?"}
    Q5 -->|yes| B2["Attend<br/>high-epss"]
    Q5 -->|no| Q6{"EPSS >= 0.10?"}
    Q6 -->|yes| C1["Track*<br/>elevated-epss"]
    Q6 -->|no| Q7{"CVSS critical<br/>or high?"}
    Q7 -->|yes| C2["Track*<br/>high-severity-no-exploitation"]
    Q7 -->|no| D1["Track<br/>baseline"]

    classDef act fill:#B2202E,stroke:#B2202E,color:#F7F9FA
    classDef attend fill:#A85200,stroke:#A85200,color:#F7F9FA
    classDef trackstar fill:#8F6A00,stroke:#8F6A00,color:#F7F9FA
    classDef track fill:#5A6472,stroke:#5A6472,color:#F7F9FA
    class A1,A2,A3 act
    class B1,B2 attend
    class C1,C2 trackstar
    class D1 track
```

The first match wins, and each outcome carries the stable rule id shown above, recorded on the report with the driving CVE. The audit row keeps the decision and a hash of the full report. The report-level verdict is the most urgent per-CVE decision. High EPSS means probability >= 0.5 or percentile >= 0.95. This is SSVC-informed and makes no claim to be a certified implementation: deployment-specific mission context is out of scope for a stateless tool.

## Architecture

```mermaid
flowchart TD
    accTitle: System context
    accDescr: The browser reaches only the Next.js frontend. The frontend proxies to the agent API, which calls the Anthropic API and reaches the MCP server over HTTP and SSE. The MCP server is the only process that talks to the public vulnerability feeds.

    B(["Browser"]) -->|"same origin"| FE

    subgraph compose["docker compose, ports on 127.0.0.1"]
        FE["frontend<br/>Next.js 15, :3000<br/>/api/* proxies"]
        API["agent-api<br/>FastAPI + Pydantic AI, :8000<br/>rails, stamps, audit"]
        MCP["mcp-server<br/>FastMCP, :8001<br/>10 typed tools"]
        AUDIT[("audit log<br/>SQLite hash chain")]
        LOCAL[("ChromaDB index<br/>ATT&CK mapping")]
        FE -->|"SSE"| API
        API -->|"MCP over HTTP+SSE"| MCP
        API --- AUDIT
        MCP --- LOCAL
    end

    API -->|"model calls"| LLM["Anthropic API"]
    MCP -->|"host-locked HTTPS"| FEEDS["public feeds<br/>NVD, CISA KEV, FIRST EPSS,<br/>OSV.dev, Exploit-DB, GitHub"]

    classDef model fill:#6D3FB5,stroke:#6D3FB5,color:#F7F9FA
    classDef feed fill:#1D5FA8,stroke:#1D5FA8,color:#F7F9FA
    class LLM model
    class FEEDS feed
```

The browser only ever sees `:3000`, with no CORS opened on the backend. The Next.js routes proxy to the agent API server-side, and the agent API stamps the verdict, the grounding assessment and the audit row after the model returns. Every free-text vendor field crossing a tool boundary is fenced as `<UNTRUSTED_CONTENT>` before it reaches the model. The sequence diagram and the trust map are in [docs/design.md](docs/design.md#triage-end-to-end); the trust boundary is the subject of [docs/case_study.md](docs/case_study.md).

## The ten tools

Each tool has a typed Pydantic contract: validated input, typed result model, typed errors, size and rate caps, and untrusted-content fencing on free-text fields. Per-tool contracts with caps and retry policies are in [docs/tools.md](docs/tools.md).

| Tool | Source | Returns |
|---|---|---|
| `cve_lookup` | NVD CVE 2.0 API | `CVEDetail`: CVSS v3, severity, CWEs, affected CPEs, references |
| `cve_semantic_search` | local ChromaDB index | ranked `CVECandidate` hits for fuzzy descriptions (hybrid dense + BM25, RRF-fused) |
| `exploit_check` | Exploit-DB CSV + GitHub code search, corroborated | `ExploitCheck`: public-PoC availability with a status per source |
| `kev_check` | CISA KEV catalog | `KevCheck`: exploited-in-the-wild, remediation deadline, ransomware flag |
| `epss_score` | FIRST.org EPSS API | `EpssScore`: 30-day exploitation probability + percentile |
| `patch_lookup` | NVD CPE configurations | `PatchAvailability`: fixed-in versions per affected product |
| `osv_lookup` | OSV.dev API | `OsvScanResult`: advisories for a package at a specific version |
| `sbom_ingest` | local parse, no network | `SbomComponentList` from CycloneDX JSON / SPDX JSON / requirements.txt |
| `nmap_parse_xml` | local parse, defusedxml | `NmapScanResult`: hosts, ports, services, version banners |
| `attack_mapping` | bundled MITRE ATT&CK mapping | ATT&CK techniques + mitigations for a set of CWE IDs |

## Verification, audit and exports

- **Grounding verification.** After every run a server-side verifier (`agent/grounding.py`) re-checks each tool-derived claim in the report (CVE identity, CVSS, KEV, EPSS, exploit and ransomware flags, ATT&CK ids) against the tool returns captured from the run's own message history. It stamps `grounded`, `suspect` or `not_evaluated` with per-claim findings onto the report and the status into the audit row, and the UI shows the result next to the model's self-assessed confidence.
- **Signal coverage.** The model may mark each feed it called as found, no entry or errored. The field is optional and nothing verifies it. Server-side, the verdict names each KEV, exploit, EPSS or CVSS signal it took from the report in `unverified_signals`.
- **Audit trail.** Each triage appends one row (best-effort, on by default) to an append-only SQLite log, sealed with `prev_event_hash` / `this_event_hash` over a canonical JSON serialization. `sec-recon-audit verify` walks the chain and exits non-zero on a broken link. The log is digest-only by default: plain query text stays out unless explicitly enabled. The chain is unkeyed and its head is not anchored outside the database. It detects an edit, deletion or reordering unless every hash from the changed row to the head is recomputed. It cannot detect such a rewrite, or a truncated tail. Internals in [docs/design.md](docs/design.md#audit-trail).
- **Exports.** A finished report renders into SARIF 2.1.0 and OpenVEX v0.2.0 through `sec-recon-export` or `POST /v1/export/{sarif,openvex}`. Product identity is never guessed, so a bare-CVE triage refuses to emit VEX, and a CVE the grounding verifier found unbacked or never checked exports as `under_investigation`.

## What it is not

- **A vulnerability scanner.** It does not enumerate your packages or images. Feed it an SBOM from a tool that does, such as syft, Trivy or cdxgen (see the known limit above for which outputs are verified).
- **A findings-management platform.** There is no deduplication, ticketing or fleet dashboard. That is DefectDojo's job.
- **A source of ground truth.** It cites NVD, KEV, EPSS and OSV. In the gate a feed failure is a coverage gap or exit `2`. In the agent a KEV, exploit, EPSS or CVSS signal no tool returned is named in `unverified_signals`, and other tool failures surface only in the model's own report.
- **A multi-tenant service.** It is single-tenant by design; API auth and rate limiting are opt-in.

## Evaluation and red team

A golden-set evaluation (`src/sec_recon_agent/eval/`) runs 11 curated queries against the live HTTP API, covering named CVEs, fuzzy descriptions, an SBOM and degraded inputs. Assertions are soft (severity within one step, expected CVE recall >= 0.5, KEV and ransomware flags honored) because the agent is probabilistic. It measures latency p50/p95, tokens and cost per triage, structured-output conformance, confidence calibration (ECE) and retrieval quality. A red-team battery sends 18 payloads in six categories, 17 prompt injections and one benign control, and reports resistance per MITRE ATLAS technique.

```bash
make up
make eval          # golden set against the live stack; bills the LLM
make redteam       # injection battery; bills the LLM
make scorecard     # regenerate SCORECARD.md from stored result JSONs
```

Both suites stay out of CI because they need a live stack and bill the LLM provider. Results land in [SCORECARD.md](SCORECARD.md), measured on sonnet. The stack defaults to haiku, which is cheaper and weaker on multi-tool cases; set `LLM_MODEL=claude-sonnet-4-6` in `.env` to match the scorecard. Commands and the model-comparison mode are in [docs/evaluation.md](docs/evaluation.md).

CI gates on a **record-replay harness** instead. Committed cassettes (`tests/cassettes/`, one frozen real trajectory per golden case) are replayed on every PR through trajectory extraction, grounding verification, SSVC and the golden scorer, at zero LLM cost. A staleness hash over the LLM-visible surface fails the gate when the prompt or a schema changes without a re-record (`make record-cassettes`). Details in [docs/evaluation.md](docs/evaluation.md#record-replay-gate).

## Security posture

The threat model in [docs/design.md](docs/design.md#threat-model) maps each HIGH finding of the first code review to the control that addressed it, with a diagram of where each control sits on the untrusted-data path. The later multi-agent audits, their P0 and P1 findings with the fixes, the P1 still open, and the open scanner alerts are in [docs/security_findings.md](docs/security_findings.md).

- **Strict typing at the model boundary.** Every tool input and output is a Pydantic model; `mypy --strict` is enforced.
- **Untrusted-content fencing.** Every free-text vendor field is wrapped with `<UNTRUSTED_CONTENT id="...">` markers at the code boundary (`mcp_server/security.py`). The id is random per server process so a forged closing tag cannot match, marker-shaped tokens inside the payload are neutralized, and the system prompt names the markers as data.
- **XXE-safe XML parsing.** `defusedxml` with `forbid_dtd=True`, tested against classic, external-DTD, parameter-entity and billion-laughs payloads.
- **Bounded resource consumption.** Every input crossing the MCP boundary is capped twice (schema `max_length` and a runtime pre-flight); outbound feeds are host-locked with size caps and post-redirect host checks.
- **Error-payload allowlist.** The SSE `error` event carries a generic message unless the exception type is allowlisted.
- **Container hardening.** Non-root users, `no-new-privileges` on every service, ports bound to `127.0.0.1`. `mcp-server`, `agent-api` and the egress proxy run a read-only rootfs with `tmpfs:/tmp`; the `frontend` container does not yet.
- **Scans in CI.** Trivy scans both images on dependency or Dockerfile changes and weekly, skipping findings with no upstream fix: a fixable CRITICAL fails the scan and fixable HIGHs land as SARIF in the Security tab. Unfixed advisories raised by Dependabot are triaged by hand in [docs/security_findings.md](docs/security_findings.md). The SBOM gate scans this repository's own dependency tree on dependency changes and weekly.
- **Spend and kill-switch rails.** A per-request round cap bounds one run. An opt-in rolling 24-hour spend ceiling (`DENIAL_OF_WALLET_USD_PER_DAY`) and a kill switch refuse `/v1/triage` before the agent is built, so a refused request spends nothing.
- **Opt-in controls.** API auth, per-IP rate limiting, a bearer token on the MCP port, and a default-deny egress proxy (`make up-egress`) that permits outbound HTTPS only to the feed hosts and the LLM provider. Setup in [docs/running.md](docs/running.md).

## Testing

At v0.1.6 the suite holds 1,496 tests: 1,493 fast and 3 slow ChromaDB round-trip tests. Feed calls are mocked and none bills an LLM. The first run that collects `tests/mcp_server/tools/test_cve_search.py`, fast suite included, downloads ChromaDB's ONNX embedder (about 80 MB). CI runs the fast suite on Python 3.12, 3.13 and 3.14, the last because the runtime images are built on `python:3.14-slim`. Coverage has a 70% floor.

```bash
make test                        # full suite (includes the 3 slow tests)
uv run pytest -m "not slow"      # fast suite, about 4 minutes (the retry tests wait for real)
uv run pytest tests/property     # property-based + adversarial corpus only
make lint                        # backend (ruff + mypy --strict) + frontend (ESLint)
```

The per-area breakdown is in [docs/design.md](docs/design.md#testing-strategy).

## Frontend

The UI has a triage console (`/triage`) with live SSE progress and the report view, a dashboard with the audit trail and the literal system prompt and tool inventory from `GET /v1/meta`, the rendered scorecard, and a guided case study. Reports export to Markdown, JSON and print-to-PDF. `/r` renders a report shared as a link: the whole report is gzip-encoded in the URL fragment, decoded locally, and shown as an unverified claim because anyone can write such a link. Component map and SSE wire protocol in [docs/frontend.md](docs/frontend.md).

## Stack

**Backend**: Python 3.12+, `uv`, `pydantic-ai-slim` (Anthropic + MCP extras only), `mcp` (FastMCP), FastAPI + `sse-starlette` + `slowapi`, ChromaDB (ONNX MiniLM embedder), `httpx` + `tenacity`, `defusedxml`, `cvss`, `pydantic-settings`, `structlog`, OpenTelemetry. **Frontend**: Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS, Radix primitives, Recharts. **Tests**: pytest, respx, Hypothesis.

OpenTelemetry tracing runs in both Python processes, with a stdout exporter by default and `make obs-up` for a Jaeger sidecar at `:16686`. Span attributes are allowlisted; user query text and vendor content are never recorded. Details in [docs/design.md](docs/design.md#observability).

## Project layout

```
sec-recon-agent/
+- src/sec_recon_agent/
|  +- agent/          # Pydantic AI agent: prompts, TriageReport schema, SSVC (ssvc.py), grounding
|  +- api/            # FastAPI app: POST /v1/triage (SSE), /v1/meta, /v1/health, /v1/audit, /v1/export/*
|  +- audit/          # SHA-256 hash-chain audit log + sec-recon-audit CLI
|  +- eval/           # golden set, runner, scorer, metrics, cost, scorecard generator
|  +- export/         # SARIF 2.1.0 / OpenVEX renderers + sec-recon-export CLI
|  +- gate/           # no-LLM SBOM gate (OSV -> KEV/EPSS/exploit -> SSVC) + sec-recon-gate CLI
|  +- redteam/        # injection payloads, scorer, CLI
|  +- mcp_server/     # FastMCP server: 10 tools + models, errors, security, auth, nvd_client
+- frontend/          # Next.js 15 App Router
+- tests/             # agent, api, audit, eval, export, gate, mcp_server, property, redteam, replay
|  +- cassettes/      # frozen real trajectories replayed as the CI gate
+- docs/              # design, case study, tools, evaluation, running, frontend, governance mappings
+- action.yml         # the SBOM gate as a composite GitHub Action
+- SCORECARD.md       # reproducible metrics (make scorecard)
```

## Documentation

- [docs/running.md](docs/running.md): the SBOM gate contract, no-Docker development, API auth and rate limiting, MCP transport auth, prebuilt images.
- [docs/design.md](docs/design.md): architecture decisions with rejected alternatives, threat model, defended invariants, testing strategy.
- [docs/tools.md](docs/tools.md): per-tool MCP contracts.
- [docs/evaluation.md](docs/evaluation.md): the eval suite, the red-team battery and the record-replay gate.
- [docs/frontend.md](docs/frontend.md): component map, SSE wire protocol, export and share.
- [docs/case_study.md](docs/case_study.md): the untrusted-data trust boundary, layer by layer.
- [docs/security_findings.md](docs/security_findings.md): review findings and open scanner alerts, with dispositions.
- Mappings: [OWASP LLM Top 10](docs/owasp_llm_top10.md), [MITRE ATLAS](docs/mitre_atlas.md), [ISO/IEC 42001](docs/iso_42001.md), [EU AI Act position](docs/eu_ai_act.md), [MCP self-audit](docs/mcp_self_audit.md).
- [SCORECARD.md](SCORECARD.md), [examples/triage_walkthrough.md](examples/triage_walkthrough.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md).

## License

MIT.
