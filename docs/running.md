# Running and deployment

Operator reference: the no-Docker development path, API authentication and rate limiting, MCP transport auth, the SBOM gate contract, and the observability endpoints. The default Docker path is in the [README](../README.md#run-the-triage-agent).

## Without Docker (for development)

```bash
uv sync                    # backend deps
uv run sec-recon-seed      # ~30s with NVD_API_KEY, ~3-5 min without

# Two terminals for the backend:
uv run sec-recon-mcp       # MCP server on :8001
uv run sec-recon-api       # agent API on :8000

# Third terminal for the frontend (dev mode with HMR):
cd frontend && npm install --legacy-peer-deps && npm run dev
# Set AGENT_API_URL=http://localhost:8000 so the Next.js proxy hits the host
```

Hit `http://localhost:3000`.

## Authentication and rate limiting

Two env switches, both default off so `make up` on a dev laptop works without ceremony.

```bash
# In .env or the host environment
API_KEYS="key-one,key-two,key-three"   # any one of these is accepted
RATE_LIMIT_PER_MINUTE=30               # per-IP cap on /v1/triage
AGENT_API_KEY="key-one"                # propagated by the Next.js proxy
```

`make up` picks them up via docker-compose. With both set:

```bash
# Direct call to the FastAPI surface (auth required)
curl -N -X POST http://localhost:8000/v1/triage \
  -H "Authorization: Bearer key-one" \
  -H "Content-Type: application/json" \
  -d '{"query": "CVE-2021-41773"}'

# Browser flow stays unchanged: the user hits /api/triage on Next.js,
# which attaches AGENT_API_KEY upstream server-side.
```

`API_KEYS` switches on `Authorization: Bearer` / `X-API-Key` enforcement on `/v1/triage`, `/v1/meta`, `/v1/audit`, and the export endpoints. The auth dependency uses `hmac.compare_digest` for constant-time comparison, and the 429 body never echoes the configured limit. `/v1/health` remains open under any configuration: container orchestrators (Docker, Kubernetes) must be able to run liveness probes without holding a key.

## Inspecting the audit trail

Every triage seals one row into an append-only, hash-chained SQLite log (`AUDIT_DB_PATH`, default `./data/audit.db`). Inspect it two ways:

- **CLI** (full access, local): `sec-recon-audit verify` walks the chain and exits non-zero on tamper; `sec-recon-audit tail --limit 20` prints recent rows; `sec-recon-audit count` prints the total. With `AUDIT_INCLUDE_QUERY=true` / `AUDIT_INCLUDE_SUMMARY=true` the CLI can see the retained plaintext.
- **HTTP** (`GET /v1/audit?limit=50`, digest-only): returns the most recent rows plus a live hash-chain verification (`verification.ok`, and `broken_event_id` when a link is broken). It **never** returns the plaintext even when retention is on - retention on disk and exposure over HTTP are separate trust boundaries - so it is safe to wire into a UI (the dashboard's audit-trail tab reads exactly this). Auth-gated like `/v1/meta`.

## Operational safety rails

Two guards in front of `/v1/triage`, both default off, both refusing with `503` **before** the agent is built (a refused request spends nothing on the LLM). They exist because an LLM endpoint reachable beyond localhost is a denial-of-wallet target: the per-run bounds cap a single run, but nothing otherwise bounds the aggregate an attacker drives by repeating requests.

Every run is charged to the budget window and sealed into the audit trail from the SSE generator's cleanup, on every exit path: report delivered, agent error, bound hit, deadline hit, or client disconnect. The last one matters most: a client that aborts the connection one round before completion is billed by the provider in full, and a rail that recorded nothing for it would be defeated by the cheapest client behaviour there is. Such runs seal with `outcome=cancelled` (an aborted run is not a success with an empty report), and the audit row records the model the run actually used, including a per-request override.

```bash
# Per-run bounds. Each stops the run when hit; the run's consumption is still
# charged and audited. Defaults sit well above the recorded golden runs
# (max 8 rounds, ~110k tokens, 107 s) and well below the pathological case.
AGENT_REQUEST_LIMIT=25          # model rounds
AGENT_TOOL_CALLS_LIMIT=40       # tool calls (rounds alone do not bound them: several per turn)
AGENT_TOTAL_TOKENS_LIMIT=250000 # input + output tokens, the cost driver
TRIAGE_DEADLINE_SECONDS=300     # wall clock; one NVD call can take ~75 s with retries
```

An unset variable keeps the built-in default (compose forwards it as an empty string, which is treated as "default", never as "disabled"); `off` disables one bound explicitly.

```bash
# Denial-of-wallet: hard ceiling on estimated LLM spend over a rolling 24h
# window, summed in-process from each run's token usage x the per-model price
# table (eval/cost.py), charged on every exit path. Over it, /v1/triage returns
# 503 until older spend ages out. The window is in memory, so it resets on
# restart -- that still bounds spend between restarts, which is the threat; a
# restart-durable counter is the production evolution.
DENIAL_OF_WALLET_USD_PER_DAY=5

# Kill-switch (two forms):
KILL_SWITCH=1                                  # persistent off for the container's life
KILL_SWITCH_FILE=/tmp/sec-recon-killswitch     # live toggle, checked per request
```

The file form disables the service without a redeploy and without a restart:

```bash
docker exec sec-recon-api touch /tmp/sec-recon-killswitch   # triage now 503s
docker exec sec-recon-api rm    /tmp/sec-recon-killswitch   # back online
```

In docker-compose `KILL_SWITCH_FILE` defaults to a tmpfs path, so the file toggle is ready to use out of the box but clears on restart; use `KILL_SWITCH=1` when you want the service to come back up still disabled. The 503 bodies are deliberately generic (the ceiling and the switch mechanism are operational details that do not belong in client responses). Network egress restriction is a separate rail (see the egress-proxy compose profile).

## MCP transport authentication

The MCP server (`:8001`) is the more powerful surface in the stack: direct tool access, no agent guardrails. By default it has no auth of its own. docker-compose publishes it on the host loopback only (`127.0.0.1:8001`), so the open default is reachable by any process on the host and by any container on the compose network, nothing further. Whenever that is not acceptable, or the port is published beyond loopback, set a shared bearer secret:

```bash
# In .env or the host environment
MCP_AUTH_TOKEN="long-random-string"
```

With the token set, every HTTP request to the MCP server must carry `Authorization: Bearer long-random-string` or the response is `401 Unauthorized` with `WWW-Authenticate: Bearer realm="mcp"`. Comparison is constant-time (`secrets.compare_digest`). Only the ASGI `lifespan` scope passes through ungated; any other non-HTTP scope (`websocket` included) is refused without reaching the app, since the SSE transport serves no websocket route. The token is held as `SecretStr` in `config.py` so it never leaks into structured logs.

The transport crosses a container boundary (the agent's Pydantic AI client speaks HTTP+SSE to `mcp-server:8001`), so the same secret has to reach both processes: docker-compose forwards `MCP_AUTH_TOKEN` to `mcp-server`, which enforces it, and to `agent-api`, whose MCP client presents it as `Authorization: Bearer <token>` on every request. One variable in `.env` enables the gate end to end; an integration test in `tests/mcp_server/test_auth.py` serves the real ASGI app on an ephemeral port, lists tools through the authenticated client, and asserts the unauthenticated one is refused. Standalone callers (third-party MCP clients, manual smoke from a separate host) must attach the header explicitly.

DNS-rebinding protection is on regardless of the token. FastMCP enables it by itself only when bound to a loopback address; in compose the server binds `0.0.0.0` so the other container can reach it, which would leave the protection off. The server therefore enables it explicitly: a request whose `Host` header is not in `MCP_ALLOWED_HOSTS` (default `127.0.0.1:*,localhost:*,[::1]:*,mcp-server:*`, `host:*` matching any port) is refused with `421`, and any request carrying a browser `Origin` header is refused outright, since nothing browser-side is meant to talk to this server. A web page that rebinds its own domain to `127.0.0.1` therefore cannot drive the published port from a visitor's browser. Extend the list if you rename the compose service or front the server with another hostname.

## Egress allowlist (opt-in)

Every tool host-locks its own outbound requests at the application layer (`*_TRUSTED_HOST` plus a post-redirect host check). The egress profile adds a network-level default-deny belt underneath that: a tinyproxy sidecar (`deploy/egress-proxy/`) that only permits outbound HTTPS to the feed hosts the tools legitimately need, with the app containers routing their egress through it.

```bash
make up-egress
# or explicitly:
docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d
```

The allowlist lives in `deploy/egress-proxy/filter` (POSIX extended regex, default-deny): `services.nvd.nist.gov`, `api.first.org`, `cisa.gov`, `gitlab.com` (+ CDN subdomains), `api.github.com`, `api.osv.dev`, `api.anthropic.com`. Anything else is refused at the proxy, so a tool coerced into a different host (an SSRF via a crafted redirect, a compromised dependency reaching out) cannot connect. The override sets `HTTPS_PROXY`/`HTTP_PROXY` on `mcp-server` and `agent-api` (httpx honors them via `trust_env`) and `NO_PROXY` for loopback + the intra-compose hosts, so the agent still reaches the MCP server directly. Keep the filter in sync when a tool gains a new feed. Verify a denied host is actually blocked:

```bash
# Allowed -> connects (HTTP 200/4xx from the host itself):
docker exec sec-recon-mcp python -c "import httpx; print(httpx.get('https://api.osv.dev/v1/query').status_code)"
# Denied -> tinyproxy refuses the tunnel (ProxyError / 403 Filtered):
docker exec sec-recon-mcp python -c "import httpx; httpx.get('https://example.com')"
```

## Observability endpoints

OpenTelemetry tracing is enabled in both Python processes. The default exporter writes spans to stdout (zero infrastructure required). Set `OTEL_EXPORTER_OTLP_ENDPOINT` (or use `make obs-up`) to ship spans to an OTLP/HTTP collector; the compose profile `observability` bundles a Jaeger sidecar at `http://localhost:16686`.

```bash
make obs-up                     # mcp-server + agent-api + frontend + jaeger
open http://localhost:16686     # Jaeger UI
make obs-down
```

Each MCP tool emits one span (`tool.cve_lookup`, `tool.exploit_check`, ...) with stable attributes: `tool.name`, `tool.success`, `cve.id`, `cve.cvss_v3_score`, `hosts.count`, `query.length`. User query text and untrusted vendor content are never recorded as attributes; tests in `tests/test_observability.py` enforce that invariant with canary strings. W3C `traceparent` propagation flows from `frontend -> /api/triage -> agent-api -> mcp-server` via the httpx instrumentation, with no manual header handling in our code.

## Audit trail configuration

Settings live in `.env` (see `.env.example`): `AUDIT_LOG_ENABLED`, `AUDIT_DB_PATH`, `AUDIT_INCLUDE_QUERY`, `AUDIT_INCLUDE_SUMMARY`. Default posture is digest-only: plain query and report summary stay off unless explicitly enabled. Audit failures never break a triage call (best-effort with a structured warning log).

```bash
uv run sec-recon-audit count                # total event count
uv run sec-recon-audit tail --limit 5       # last 5 rows, human-readable
uv run sec-recon-audit tail --limit 5 --json
uv run sec-recon-audit verify               # walks the full chain; exit 1 on tamper
```

## Exporting a report

A saved `TriageReport` JSON (the `final` SSE event payload, or the frontend's raw-JSON export) renders into SARIF 2.1.0 or OpenVEX v0.2.0 without touching the LLM:

```bash
uv run sec-recon-export sarif report.json --artifact-uri data/sbom.json > triage.sarif
uv run sec-recon-export openvex report.json \
    --product "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" > triage.vex.json
```

The same renders are exposed statelessly over HTTP (same auth as the other endpoints):

```bash
curl -s localhost:8000/v1/export/sarif \
    -H 'content-type: application/json' \
    -d "{\"report\": $(cat report.json), \"artifact_uri\": \"data/sbom.json\"}"
```

OpenVEX requires the purl(s) of the triaged product (`--product`, repeatable): product identity is never guessed, so a bare-CVE triage exports SARIF but refuses VEX.

Both exports follow the report's grounding stamp per CVE. A CVE becomes an OpenVEX `affected` statement only when grounding backs its identity; a flag on a signal field (KEV, KEV due date, EPSS, CVSS, exploit, ransomware) keeps it `affected` with the note in `status_notes`. It becomes `under_investigation`, with the reason in `status_notes`, when grounding found its id unbacked or could only see it in unparseable tool output, when the report has no stamp or a `not_evaluated` one, or when a suspect stamp's findings were truncated and none of the listed ones names this CVE. SARIF keeps the severity level and labels every result with `properties.grounding` (`verified`, `flagged`, `unverified`). The export trusts the `grounding` block it is handed: it cannot re-verify a stamp without the run's trajectory.

## SBOM gate

`sec-recon-gate` chains the same tool logic in-process with no LLM anywhere: the `sbom_ingest` parser -> `osv_lookup` once per distinct package -> KEV / EPSS / exploit enrichment per unique CVE -> a deterministic SSVC decision per finding -> a CI verdict.

```mermaid
flowchart TD
    accTitle: SBOM gate pipeline and exit codes
    accDescr: The gate reads the whole SBOM, nested CycloneDX components included, sets aside the document root and the other nodes that are not dependencies, counts entries it cannot read as rejected, skips components it cannot query and lists them, looks up OSV advisories once per distinct package under the name OSV uses, folds aliases into unique CVEs, then checks KEV. An unusable SBOM, an SBOM above 10,000 components, an OSV outage (20 availability failures in a row, or every lookup failed and at least one for availability reasons), OSV refusing every lookup per package, a document that listed something of which nothing was eligible for a lookup, or an unreachable KEV catalog exits 2. A partial OSV failure, a truncated advisory list and EPSS or exploit failures become coverage gaps. Each finding gets an SSVC decision, the reports are written, and the policy exits 1 or 0.

    S(["SBOM<br/>CycloneDX - SPDX - requirements.txt"]) --> I{"usable SBOM,<br/>at most 10,000 components<br/>at every nesting depth?"}
    I -->|no| X2["exit 2<br/>the gate could not run"]
    I -->|yes| P["partition components<br/>no version, no ecosystem, unsupported ecosystem,<br/>purl that names no OSV package:<br/>skipped, listed, counted as gaps<br/>unreadable entries: rejected, counted as gaps<br/>document root and non-package nodes: set aside, counted"]
    P --> O["osv_lookup once per distinct package<br/>under the OSV name rebuilt from the purl<br/>a failed lookup is skipped, listed, counted as a gap"]
    O --> A{"OSV unreachable?<br/>20 availability failures in a row,<br/>or every lookup failed and<br/>at least one for availability reasons"}
    A -->|yes| X2
    A -->|no| N{"something listed, nothing scanned?<br/>nothing eligible for a lookup,<br/>or OSV refused every lookup"}
    N -->|yes| X2
    N -->|no| F["fold GHSA / PYSEC aliases<br/>into unique CVEs"]
    F --> K{"KEV catalog<br/>reachable?"}
    K -->|no| X2
    K -->|yes| E["EPSS per CVE<br/>exploit_check, skipped for CVEs on KEV<br/>failures become coverage gaps"]
    E --> D["SSVC per finding<br/>same rules as the triage path"]
    D --> R["GateReport + SARIF + OpenVEX"]
    R --> Q{"finding at or above --fail-on,<br/>or a gap under --strict?"}
    Q -->|yes| X1["exit 1<br/>policy failure"]
    Q -->|no| X0["exit 0<br/>passed"]

    classDef code fill:#0F766E,stroke:#0F766E,color:#F7F9FA
    classDef act fill:#B2202E,stroke:#B2202E,color:#F7F9FA
    classDef track fill:#5A6472,stroke:#5A6472,color:#F7F9FA
    class D code
    class X1,X2 act
    class X0 track
```

```bash
uv run sec-recon-gate sbom.json --sarif gate.sarif --openvex gate.vex.json --report gate.json
uv run sec-recon-gate requirements.txt --fail-on attend --strict
```

Exit codes are the CI contract:

| Code | Meaning | When |
| --- | --- | --- |
| `0` | passed | no finding met the `--fail-on` threshold (default `act`; `attend`, `track-star`, `never` available) and, under `--strict`, there is no coverage gap |
| `1` | policy failure | a finding met the threshold, or there is a coverage gap under `--strict` |
| `2` | the gate could not run | bad usage; unreadable or unusable SBOM; more than 10,000 components; the document listed something and nothing was scanned (nothing was eligible for a lookup, or OSV refused every lookup); OSV unreachable (20 availability failures in a row, or every lookup failed and at least one for availability reasons); KEV catalog unreachable; a failed import or any other unexpected error (one line on stderr, no traceback) |

What the gate guarantees, exactly. It never passes a truncated SBOM, a document that listed something of which nothing was scanned, or an OSV or KEV outage: each of those exits `2`. The only input it passes without having scanned anything is a CycloneDX or SPDX document that lists nothing at all: no root, no components, no packages. A document holding only its root (a CycloneDX `metadata.component`, an SPDX document root) exits `2` whatever that root carries, and so does a requirements.txt with no requirement line, as it always did. Without `--strict` it also passes a partially scanned document, with every gap named on the summary line and in the report. With `--strict` any gap fails the gate. Exit `1` is reserved for the policy: a crash is never reported as "the dependency tree is bad".

**Component cap.** The gate reads up to 10,000 deduplicated components (`GATE_MAX_COMPONENTS`), nested ones included, and reports the real total. Above that it exits `2`; it never scans a prefix and passes. The parser stops one component past the cap instead of building everything a 5 MB document can list, so the line on stderr names the cap and where reading stopped (`more than 10,000 components (reading stopped at 10,001)`), not the document's full count. The 500-component cap of the `sbom_ingest` MCP tool protects the agent's context window and does not apply here.

**Nested components.** A CycloneDX component can carry its own `components` list, and a generator that nests instead of flattening puts real dependencies there, the copies of a package installed under its parent for example. The gate reads every level, in document order, and treats a nested entry like any other: same validation, same skip reasons, same count toward the cap. The `sbom_ingest` MCP tool still returns the top level only.

**What counts as a component.** Some nodes describe the scanned tree and are not dependencies: Trivy marks each lockfile with an `application` node that has no version and no purl, syft lists files and the operating system, and SPDX generators emit a package for the scanned directory or image itself. These are set aside: they are outside `components_total`, they are not gaps, and the report counts them in `non_package_count`. The rule is:

- The document root, always. It is the project under examination, not one of its dependencies: the CycloneDX `metadata.component`, and, when an SPDX document describes exactly one element, the package whose `SPDXID` is listed in `documentDescribes` or is the target of a `DESCRIBES` relationship from `SPDXRef-DOCUMENT`. Whatever type, version or purl it carries, it counts once in `non_package_count` and is never looked up. An SPDX document that describes several elements, or whose described id is carried by more than one package, has no single root: its described packages stay components, and one is set aside when it has no version and no purl the gate can look up, or under the purpose rules below. To gate an artifact itself, list it as a component: the root is never judged. The `components` nested under a CycloneDX root are still read like any others.
- CycloneDX: a `file` or `operating-system` node, and an `application` node without a version.
- SPDX: a package whose `primaryPackagePurpose` is `FILE`, `OPERATING-SYSTEM` or `CONTAINER`, and one whose purpose is `APPLICATION` and that has no version.

The last two rules have one exemption: a node that carries a usable purl in an ecosystem the gate looks up (pypi, npm, golang, maven, cargo, nuget, gem) stays a component, so nothing scannable is hidden by its type or purpose. A `file` node with `pkg:npm/...` is scanned. One with `pkg:oci/...`, `pkg:generic/...` or `pkg:github/...` is set aside: such a purl identifies the node and still leaves nothing to scan it by. The exemption does not apply to the root, and the rules do not reach nodes of any other type: a `library` with a `pkg:deb/...` purl is an `unsupported_ecosystem` gap, as it should be. The SPDX rules were written from the SPDX 2.3 field definitions and have not been checked against the output of real generators.

**Entries the gate cannot read.** A CycloneDX or SPDX entry that is not an object, or has no name, or whose name is not a package identifier, counts in `rejected_count` and is a gap: an entry with a perfectly good purl and an empty name is a dependency nobody scanned. A `components` or `packages` value that is not a list is a malformed SBOM (exit `2`), not an empty one; only an absent key or a JSON `null` reads as "lists nothing". A JSON document that carries both a CycloneDX marker (`bomFormat` or `components`) and an SPDX one (`spdxVersion` or `packages`) is malformed too: read as one format, the other half would never be opened.

**Package names.** Each component is looked up under the name OSV uses for its ecosystem, rebuilt from the purl: `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1` is queried as `org.apache.logging.log4j:log4j-core`, `pkg:npm/%40babel/traverse@7.23.0` as `@babel/traverse`, `pkg:golang/github.com/gin-gonic/gin@v1.9.0` as `github.com/gin-gonic/gin`. A component with no purl (a requirements.txt entry) is queried under its name. A component whose purl is present but yields no OSV name is not queried under its bare SBOM name, which would match nothing and read as clean: it is skipped as `no_package_identity`. That covers a Maven purl without its group (`pkg:maven/log4j-core@2.14.1`), a name outside the 200-character identifier bounds, a percent-encoded version separator that would end up inside the name (`pkg:npm/%40babel/traverse%407.23.0`), a segment that decodes to contain a `/` in any ecosystem but Go (`pkg:pypi/a%2Fb@1.0`), a `:` inside a segment, written out or as `%3A` (`pkg:maven/g%3Aa/b@1`), a namespace in an ecosystem that has none (`pkg:pypi/acme/requests@2.0.0`; the same for cargo, gem and nuget), and an npm purl with more than a scope and a name or with a scope that does not start with `@` (`pkg:npm/a/b@1`). When the rebuilt name and the SBOM name differ only by case (a generator that lowercases purls, a Go module such as `github.com/BurntSushi/toml`), the SBOM name is queried as written. Components that map to the same package, ecosystem and version share one lookup.

**Nothing scanned.** When the document listed anything at all (components, rejected entries, set-aside nodes) and not one component was scanned, the gate exits `2`. The case most people meet first is a container image SBOM whose packages are all deb, apk or rpm: OSV lookups here cover PyPI, npm, Go, Maven, crates.io, NuGet and RubyGems, so every component is `unsupported_ecosystem`, nothing is scanned, and a run that exited `0` in v0.1.4 now exits `2`. The others: a lockfile of another ecosystem passed by mistake, a requirements.txt of ranges only, and a scan of the wrong directory that found only files or only its own root. A project with no dependencies at all is in this group too when its generator writes the project itself as the document root: the root is set aside, with or without a purl, nothing is left to scan, and the run exits `2`, not `0`. The line names each count: `unusable SBOM: nothing in it could be scanned; components: 3 (unsupported_ecosystem=3), rejected entries: 0, non-package nodes: 0`. When there were lookups and OSV refused every one of them for a reason that is not an availability failure, the SBOM is not what is wrong, and the line starts with the cause instead: `OSV refused every lookup (last: OSV returned HTTP 403); nothing could be scanned; components: 3 (osv_error=3), rejected entries: 0, non-package nodes: 0`. A CycloneDX or SPDX document that lists nothing (no root, and an empty `components` or `packages` list or none) still exits `0`.

**OSV failures.** A lookup that fails while others answer is a gap (`osv_error`). The gate does not wait for a whole large SBOM to fail before calling an outage: after 20 lookups in a row, in completion order, fail for availability reasons (a transport error, a timeout, a 5xx or a 429), it cancels the lookups in flight, starts no more and exits `2`. That takes about ten seconds on a refused connection or a 5xx, and up to about three minutes when OSV does not answer at all (15 s timeout, 3 attempts per lookup). A 4xx other than 429, or a malformed answer, is treated as a per-package failure and resets the count. When every lookup fails, the gate exits `2` as well: as an OSV outage (`OSV unreachable, refusing to gate blind: ...`) if at least one failure was an availability failure, otherwise with `OSV refused every lookup (last: <the last error>); nothing could be scanned; ...`, since OSV answered and refused each query. The error text in that line comes from the network, so it is collapsed to one line and capped at 500 characters.

**Coverage gaps.** A gap is anything the gate did not see: a component it could not scan (`no_version`, `no_ecosystem`, `unsupported_ecosystem`, `no_package_identity`, or `osv_error`), a source entry the parser rejected, a component whose advisory list is incomplete (OSV returned more than the 100 advisories the lookup keeps, its answer continues on another page, or it sent an advisory the lookup dropped because its id is not a usable identifier), or a finding whose EPSS or exploit feed errored. Skipped components are listed in the report's `skipped` section with a reason, rejected entries are counted in `rejected_count`, truncated advisory lists in `advisories_truncated_count`, and the total is `policy.coverage_gaps`. Without `--strict` gaps do not change the exit code, but the summary line on stderr names them (`skipped: no_version=2, osv_error=1; rejected: 3; advisories truncated: 1; coverage gaps: 7`). With `--strict` any gap exits `1`.

**requirements.txt.** Only a `name==version` pin carries a version. Any other specifier (`>=`, `<`, `~=`, `!=`, a range, a wildcard) yields the component without one, so the gate skips it as `no_version` instead of querying a bound the line may even exclude. `--hash=sha256:...` and `--hash sha256:...` options are accepted on the same line or on backslash-continued lines. Lines that add no dependency are ignored: index and binary options (`-i` / `--index-url`, `--extra-index-url`, `--trusted-host`, `-f` / `--find-links`, `--no-binary`, `--only-binary`, `--prefer-binary`, `--require-hashes`, `--pre`, `--no-index`, `--use-feature`), and constraints files (`-c` / `--constraint`). Every option on the line has to be one of those: `--pre -r extra.txt` still includes a file and is not ignored. Lines that may hide dependencies are counted in `rejected_count`: `-r` / `--requirement` (the gate does not read included files), `-e` / `--editable` with any target, URLs and paths. That includes `-e .`: installing the project brings in the dependencies its own metadata declares, and they are not on that line. `uv export` writes `-e .` by default, so export with `uv export --no-emit-project` to avoid the gap; in a uv workspace use `--no-emit-workspace`, which leaves out every workspace member, the root project included. Scan a fully resolved export: `uv export --no-emit-project`, `pip-compile` or `pip freeze`. A file with no requirement line at all (comments and options only) is not read as "no dependencies": it exits `2`.

**Upgrading from v0.1.5.** v0.1.6 is a security release for the gate and its action; the report format is unchanged. What a consumer will notice:

- An omitted `github-token` now reads as no token. Exploit coverage on a finding is `degraded` (ExploitDB only) where v0.1.5 reported `error`, so `policy.coverage_gaps` drops by one per finding and `--strict` no longer fails on that alone. A verdict can also rise: the errored lookup hid public-exploit evidence.
- The gate reads no `.env` and keeps its feed caches outside the directory it runs in (see "Configuration and caches" below). A `CHROMA_PERSIST_DIR` that is relative, or that points inside `GITHUB_WORKSPACE`, exits `2`.
- The action ignores uv configuration files, the user-level and system-level ones on the runner included. If the runner reaches packages only through an index configured there, set `UV_DEFAULT_INDEX` on the step that uses the action.
- The action can be used twice in one job.
- A whitespace-only `MCP_AUTH_TOKEN` stops every entry point at startup, the gate included (exit `2`). Leave it empty or unset.

**Upgrading from v0.1.4.** The report keeps `schema_version: 1` and every existing field, but a consumer will notice these changes:

- `policy.coverage_gaps` is wider. It used to count failed OSV lookups and findings with an errored EPSS or exploit feed. It now also counts every component that was not scanned for any other reason, every rejected source entry and every truncated advisory list. Expect a larger number on the same SBOM, without `--strict` too.
- `--strict` fails on any of those gaps, not only on feed errors. An SBOM with versionless or unsupported components that passed `--strict` before now exits `1`.
- New exit `2` cases, where earlier releases exited `0` or `1`: more than 10,000 components (earlier releases scanned the first 500 and reported a verdict); a document that listed something of which nothing was scanned; OSV unreachable; OSV refusing every lookup (its line starts with `OSV refused every lookup`); an unexpected error or a failed import (earlier releases exited `1` with a traceback).
- The "nothing scanned" case you are most likely to meet: a container image SBOM whose packages are all deb, apk or rpm. None of those ecosystems is scanned, so v0.1.4 reported zero findings and exited `0`; it now exits `2`. The same goes for a document that holds only its own root and no dependency, with or without a purl on that root: a CycloneDX `metadata.component` with no components, or an SPDX document whose only package is its document root. A project with no dependencies whose generator writes the project as the root therefore exits `2`.
- The document root is never a component and never looked up. The CycloneDX `metadata.component` and the SPDX document root (the one element the document describes; several described elements are not roots) are set aside and counted in `non_package_count`, whatever they carry. v0.1.4 did not read the CycloneDX root at all, and read the SPDX root as a component.
- `components` or `packages` set to something that is not a list: an empty non-list such as `{}` or `""` used to read as an empty list and pass, and now exits `2`. A non-empty one (`"oops"`, `{"a": 1}`) already exited `2`. `null` still reads as absent.
- A JSON document carrying both CycloneDX and SPDX markers exits `2`. It used to be read as CycloneDX, its `packages` never opened.
- Nested CycloneDX components are read at every depth, including whatever is nested under the document root, `metadata.component`. Earlier releases read the top level of `components` only, so an SBOM from a generator that nests components can show components, findings and gaps it never showed before.
- Maven, scoped npm and Go components are now queried under the name OSV uses, so advisories that were never matched before can appear and fail the gate. A purl that does not have the shape of a name in its ecosystem (a namespace on a PyPI, cargo, gem or NuGet purl, for instance) is skipped as `no_package_identity` instead of queried.
- Nodes that are not dependencies are set aside instead of counted as unscanned components: CycloneDX `file`, `operating-system` and versionless `application` nodes; SPDX `FILE`, `OPERATING-SYSTEM` and `CONTAINER` packages and versionless `APPLICATION` packages. One of these stays a component only when it carries a purl in an ecosystem the gate looks up; with a purl of any other type (`pkg:oci/...`, `pkg:generic/...`, `pkg:github/...`) it is set aside.
- CycloneDX and SPDX entries that are not objects or have no name used to vanish and are now counted in `rejected_count`.
- requirements.txt: a range specifier is no longer queried at its bound. `requests>=2.6.0` used to be scanned as 2.6.0 and is now skipped as `no_version`. Hashed lines, which used to be dropped or to get the whole file refused, now parse. Lines that may hide dependencies (`-r`, `-e`, URLs, paths) used to vanish and are now counted as rejected. That includes the `-e .` line `uv export` writes for the project itself: export with `uv export --no-emit-project`, or `--strict` fails on that one gap.
- New report fields: `rejected_count`, `non_package_count`, `advisories_truncated_count`, and the skip reason `no_package_identity`. `sbom_truncated` stays and is always `false`.
- `components_total` is the real deduplicated count, nested components included, no longer capped at 500, and excludes the nodes counted in `non_package_count`.
- The action reports as `2` an exit `0` or `1` that left no report file and any exit code other than `0`, `1` or `2`. It passes the SBOM path after `--`, so a path spelled like an option is read as a path. Its `strict` input is read case-insensitively, and a value that is neither `true` nor `false` stops the step with exit `2`.

Feed posture: the CISA KEV catalog and the ExploitDB index are downloaded once and cached on disk (24 hours and 7 days; where is below); EPSS is queried per unique CVE with bounded concurrency; the GitHub exploit-search arm runs only when `GITHUB_TOKEN` is set in the process environment (findings are marked `degraded` otherwise, never silently downgraded) and is skipped entirely for CVEs already on KEV, whose decision is already Act. GHSA / PYSEC records aliasing the same CVE fold into one finding with the sibling ids preserved in `aliases`.

**Configuration and caches.** The gate is started inside the repository it scans, so the `sec-recon-gate` process takes nothing from the current directory except the SBOM path it is given. (That sentence is about the CLI process; what the action's other steps read is under [As a GitHub Action](#as-a-github-action).) It reads no `.env`: `GITHUB_TOKEN` and `CHROMA_PERSIST_DIR` reach it through the process environment only (the shell, or `env:` in a workflow). A `GITHUB_TOKEN` that lives only in the project's `.env` does not reach the gate: export it. The KEV catalog and the ExploitDB index are cached per user, in `$XDG_CACHE_HOME/sec-recon-agent/` when `XDG_CACHE_HOME` is an absolute path and in `~/.cache/sec-recon-agent/` otherwise. `CHROMA_PERSIST_DIR` in the environment overrides that location: the caches go in its parent directory, the rule the triage stack follows, and a blank value counts as unset.

A cache file is trusted on its age alone, so the cache directory has to be one the scanned repository cannot fill. The gate exits `2`, with one line naming the directory, when it is not an absolute path (a relative value, or a `~/...` written in a YAML `env:`, where nothing expands the tilde and the result is a directory named `~` in the checkout) or when it lies under `GITHUB_WORKSPACE`. Outside GitHub Actions (a local run, or another CI system such as GitLab, whose cache covers only paths inside the project directory) there is no `GITHUB_WORKSPACE` to compare against: an absolute path inside the project being scanned is accepted and trusted, so do not point `CHROMA_PERSIST_DIR` there. The per-user default follows `HOME` and `XDG_CACHE_HOME`: when either is set to a directory inside the checkout, the cache is inside the checkout too. The per-user default is shared by every job that runs as the same user. On a persistent self-hosted runner another job can leave a cache there, so set `CHROMA_PERSIST_DIR` to a directory created for the job. The directory has to be writable: a run that cannot store the KEV catalog exits `2`.

Through v0.1.5 the gate loaded `.env` from the current directory and cached under `./data/`, so a pull request could commit `data/cisa_kev_catalog.json` with a CVE removed and take the KEV signal away from its own gate run; the finding is written up in [security_findings.md](security_findings.md), and what to do on v0.1.5 is under [As a GitHub Action](#as-a-github-action). The MCP server and the agent API are unchanged: they read `.env` and keep the index and the caches under `./data`.

The full `GateReport` JSON (findings, per-feed coverage, skipped components, aggregate SSVC, policy) goes to stdout or `--report`; `--sarif` and `--openvex` render through the same renderers as `sec-recon-export`, with every VEX statement bound to the affected component's own purl (synthesized only for PyPI components from requirements.txt, where the mapping is mechanical; other identity-less findings are excluded and reported, never guessed).

### As a GitHub Action

The gate ships as a composite action at the repository root; the action ref is the package source and its `uv.lock` is the dependency source (installed with `--require-hashes`), so pinning the action pins the gate's code and every runtime dependency. The build backend comes from the same lock: the `build` dependency group pins hatchling, the action installs it with `--require-hashes` and builds the package with `--no-build-isolation --offline`, so nothing is resolved at install time; the backend stays in the gate's venv, never imported by the gate. Releases through v0.1.5 fetched the backend from PyPI with no hash on every run.

Use `v0.1.6` or later: it fixes the three issues described on this page that let the scanned repository steer the gate. `v0.1.1` and `v0.1.0` installed their dependencies unlocked and no longer start: the resolver now picks mcp 2.x, where `FastMCP` does not exist.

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
      github-token: ${{ github.token }} # optional: exploit-search arm; omitting = degraded, not silent
```

Inputs mirror the CLI (`strict`, `artifact-uri`, `upload-sarif`, `sarif-category`, `python-version`); outputs expose `verdict`, `exit-code`, and the three document paths. The SARIF upload happens before the verdict is enforced, so alerts reach the Security tab even when the gate fails the job. This repository dogfoods the action in `.github/workflows/ci-sbom-gate.yml` (self-scan on dependency changes + weekly cron, artifact attestations on non-PR runs, verifiable with `gh attestation verify`).

**What the action takes from the workspace.** The workspace is the consumer's checkout: the repository under scan, pull request included. From v0.1.6 the action takes from it the SBOM at `sbom-path` and nothing that configures the gate or its installation. Step by step:

- Setup and installation do not run in the workspace. The setup action looks for `uv.toml` and `pyproject.toml` in its working directory, and so does uv; both steps are given the action's own directory (`github.action_path`) instead. The setup step also installs an exact uv version, not a `required-version` read from a file. The install step runs uv with `UV_NO_CONFIG=1` and `UV_NO_CACHE=1`, every interpreter and path on the command line and the venv created with `--no-project`: no configuration file is read from any directory, and a cache directory exported earlier in the job is not used. When the action is called from its own repository (`uses: ./`, as this repository's self-scan does), the action's directory and the workspace are the same directory.
- The gate step runs in the workspace, because `sbom-path` is relative to it, and reads the SBOM and nothing else there. It starts the gate as `python -I -m sec_recon_agent.gate.cli` with the venv's interpreter: isolated mode ignores `PYTHONPATH` and every other `PYTHON*` variable and keeps the current directory off `sys.path`, so a job-level `PYTHONPATH` that points at the workspace does not let a committed `sitecustomize.py` run in the gate. The install step empties `PYTHONPATH` for the same reason. It creates its cache directory for that invocation with `mktemp -d` under `$RUNNER_TEMP` and sets `CHROMA_PERSIST_DIR` itself, overriding one set on the calling step. The gate under the action therefore reads only a cache it downloaded in that step, at the cost of one KEV and one ExploitDB download per invocation.
- The SARIF upload step is `github/codeql-action/upload-sarif`: it reads the checkout's git metadata to name the commit the alerts belong to. That is the upload action's own behaviour and does not reach the verdict.

One route is left to the job's environment: `PATH`. The steps find `uv`, `mktemp` and the other commands they run through it, and the action does not rewrite it, so a `$GITHUB_PATH` entry or a `PATH` that points into the checkout (`bin/`, `node_modules/.bin`) runs a committed file in the action's steps. Keep such entries out of the job that gates.

Two consequences for consumers. `UV_NO_CONFIG` also turns off user-level and system-level uv configuration on the runner: if the runner reaches packages only through an index or mirror configured there, set `UV_DEFAULT_INDEX` in the `env:` of the step that uses the action. And pull requests you do not trust need ephemeral runners. The runner empties `$RUNNER_TEMP` at the start and end of each job (except files its user cannot delete), so the gate's venv and caches start clean; what a persistent runner keeps between jobs is executable (the tool cache holding the uv binary, uv-managed interpreters, the runner user's home), and the action cannot vouch for it after a job that ran someone else's code.

**On v0.1.5 and earlier.** Two things committed to the scanned repository steer those releases: the feed caches and `.env` described above, and uv configuration. The install step runs uv in the workspace, where a committed `uv.toml` or `[tool.uv]` table chooses the package index; the build backend is fetched from that index with no hash and runs in the gate's environment, with the `github-token` input of the step that follows. How much that is worth depends on the trigger. On a `pull_request` run from a fork the token is read-only and the job has no secrets. On a pull request from a branch of the same repository, or under `pull_request_target`, the code runs with what the job has: the token's permissions, the checkout's persisted credential and, when granted, OIDC. Both are fixed in v0.1.6. Until you move to it, set two variables on the step that uses the action:

```yaml
  - uses: Shurtug4l/sec-recon-agent@v0.1.5
    env:
      CHROMA_PERSIST_DIR: ${{ runner.temp }}/sec-recon-gate-cache/cve_index
      UV_NO_CONFIG: "1"
    with:
      sbom-path: sbom.cdx.json
```

The process environment outranks `.env` and v0.1.5 does not set `CHROMA_PERSIST_DIR` itself, so both caches move out of the checkout and a value in a committed `.env` loses. That line covers the caches only, not the install step. `UV_NO_CONFIG` is for the install step: the calling step's environment reaches the action's steps, and with it uv does not read the committed `uv.toml` or `[tool.uv]`, which is what chose the index. This workaround has not been tested on a runner. It leaves one thing open: v0.1.5's setup step still takes `required-version` from the checkout, so the pull request still picks the uv release that runs the install. Where the gate runs on pull requests from people you do not trust, move to the fixed release.

## Prebuilt images (GHCR)

Tagged releases (`v*`) publish both images to GHCR, multi-arch (amd64 + arm64), with BuildKit supply-chain attestations (SLSA provenance `mode=max` + SBOM) attached to the image index:

```bash
docker pull ghcr.io/shurtug4l/sec-recon-agent:0.1.6
docker pull ghcr.io/shurtug4l/sec-recon-frontend:0.1.6

# inspect the published attestations
docker buildx imagetools inspect ghcr.io/shurtug4l/sec-recon-agent:0.1.6
```

`latest` tracks the newest semver tag. To run the stack from the registry instead of a local build, override the two `image:` values in `docker-compose.yml` (the compose file builds locally by design; the registry is the sharing channel, not the dev loop). An Anthropic API key and a seeded ChromaDB volume are still required - see the sections above.
