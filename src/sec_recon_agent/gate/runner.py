"""In-process orchestrator: SBOM -> OSV -> KEV/EPSS/exploit -> SSVC -> policy.

Deterministic and LLM-free by design: this runs on every pull request of a
consumer repo, so it must be reproducible, bill nothing, and leave no prompt
surface for the SBOM content to attack. The chain reuses the MCP tool
functions directly (the FastMCP decorator returns the original callables) -
same typed models, same host-locking, same feed caps as the agent path.

Direct calls bypass the MCP argument-validation layer, so the one input this
module receives from outside (the SBOM text) is size-guarded here before
parsing.

The SBOM is read whole or refused. The parser is the one behind sbom_ingest,
called with its gate reading (parse_sbom(gate=True)) and without that tool's
500-component cap, which exists to protect the agent's context: the gate
scans up to GATE_MAX_COMPONENTS and raises above it, because a verdict over
a prefix of the SBOM is a false green. Under the gate reading nested
CycloneDX components are read at every depth, an entry the parser cannot
read counts as rejected, and what is not a dependency is set aside and
counted, not reported as a component the gate failed to scan: the document
root always (it is the project under examination, never looked up), and
files, the OS, SPDX container packages and per-lockfile `application` markers unless
they carry a purl in an ecosystem the gate looks up. Each component is looked up
under the name OSV uses for its ecosystem, rebuilt from the purl
(gate/osv_name.py); a purl that yields no such name is a gap, never a lookup
under the bare SBOM name. Components that map to the same query share one
lookup. A document that listed anything (components, rejected entries,
set-aside nodes) of which nothing was scanned raises: a verdict over nothing
is not a pass. Only a CycloneDX or SPDX document that lists nothing at all
passes without a scan; the parser refuses a requirements.txt with no
requirement line.

Feed posture, per feed:
- OSV is the only advisory source: when every lookup fails there is nothing
  to gate on, so the run raises instead of reporting zero findings. A
  breaker raises as soon as OSV_BREAKER_THRESHOLD lookups in a row fail for
  availability reasons (transport error, timeout, 5xx, 429), cancelling the
  rest, so an outage is not reported only after every component has
  exhausted its retries: about ten seconds on a refused connection or a
  5xx, up to about three minutes when OSV does not answer at all. A partial
  failure skips those components and counts them as gaps.
- KEV is the Act driver: a gate that cannot see the KEV catalog must not
  pass, so any KEV failure raises instead of degrading.
- EPSS / exploit failures degrade per-CVE and are recorded on the finding's
  coverage.
- `strict` mode fails the gate on any gap: a component that was not scanned
  (whatever the skip reason), a source entry the parser rejected, a
  component whose advisory list was truncated, or a finding with an errored
  feed.
- exploit_check is skipped for CVEs already on KEV: the decision is already
  Act and cannot escalate, and the GitHub search arm is rate-limited
  (10 req/min) - on a large SBOM that skip is the difference between
  seconds and tens of minutes.

Enrichment is deduplicated per CVE across components; the first lookup per
locally-cached feed (KEV catalog, ExploitDB CSV) runs alone to warm the
cache before the parallel fan-out, so concurrent first-calls never race the
download.
"""

import asyncio
import re
from collections import Counter
from collections.abc import Awaitable, Callable
from typing import cast, get_args

from sec_recon_agent.agent.schema import SsvcBasis, SsvcDecision
from sec_recon_agent.agent.ssvc import (
    SsvcSignals,
    assess_from_signals,
    decide_for_signals,
    decision_rank,
)
from sec_recon_agent.gate.models import (
    FailOn,
    FeedCoverage,
    FindingCoverage,
    GateFinding,
    GatePolicy,
    GateReport,
    SkippedComponent,
    SkipReason,
)
from sec_recon_agent.gate.osv_name import osv_package_name
from sec_recon_agent.gate.severity import severity_from_token
from sec_recon_agent.mcp_server.errors import (
    EpssError,
    ExploitsError,
    OsvConnectionError,
    OsvError,
    OsvRateLimitError,
    OsvServerError,
    SbomError,
    SecReconError,
)
from sec_recon_agent.mcp_server.models import (
    EpssScore,
    EpssStatus,
    ExploitArmStatus,
    ExploitCheck,
    KevCheck,
    OsvEcosystem,
    OsvScanResult,
    OsvVuln,
    SbomComponent,
)
from sec_recon_agent.mcp_server.tools.epss import epss_score
from sec_recon_agent.mcp_server.tools.exploits import exploit_check
from sec_recon_agent.mcp_server.tools.kev import kev_check
from sec_recon_agent.mcp_server.tools.osv import osv_lookup
from sec_recon_agent.mcp_server.tools.sbom import SBOM_MAX_CONTENT_BYTES, parse_sbom
from sec_recon_agent.version import package_version

# The gate's own component cap. sbom_ingest stops at 500 to protect the
# agent's context; a gate that scanned a prefix and passed would be a false
# green, so this path reads the whole SBOM or refuses it. 10,000 bounds the
# OSV fan-out a single (possibly hostile) SBOM can drive.
GATE_MAX_COMPONENTS = 10_000
# Consecutive availability failures (in completion order) after which the
# gate stops asking OSV and reports an outage.
OSV_BREAKER_THRESHOLD = 20

# One OSV query: (package name as OSV spells it, ecosystem, version).
OsvKey = tuple[str, OsvEcosystem, str]

_OSV_ECOSYSTEMS: frozenset[str] = frozenset(get_args(OsvEcosystem))
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

_FAIL_ON_DECISION: dict[str, SsvcDecision] = {
    "act": SsvcDecision.ACT,
    "attend": SsvcDecision.ATTEND,
    "track_star": SsvcDecision.TRACK_STAR,
}


class OsvRefusedEveryLookupError(SecReconError):
    """Every OSV lookup of a run failed, and none for an availability reason.

    OSV was reachable and refused each query (a 4xx, an answer from another
    host, a malformed payload), so nothing was scanned. Neither an unusable
    SBOM nor an outage: its message is the whole line the CLI prints, cause
    first, with the upstream error text already collapsed to one line and
    capped.
    """


def _cve_alias(vuln: OsvVuln) -> str | None:
    """The CVE id to enrich with, from the advisory id or its aliases."""
    if _CVE_RE.match(vuln.id):
        return vuln.id
    for alias in vuln.aliases:
        if _CVE_RE.match(alias):
            return alias
    return None


def _dedupe_advisories(vulns: list[OsvVuln]) -> list[tuple[OsvVuln, str | None]]:
    """Fold advisories that describe the same vulnerability on one component.

    OSV routinely returns a GHSA and a PYSEC record aliasing the same CVE;
    emitting both would duplicate every downstream artifact (two SARIF
    results collapsing onto one fingerprint, two VEX statements for one
    vulnerability). Group by the effective id (CVE alias when present, else
    the advisory's own id), pick the richest record deterministically
    (has-severity, then has-fixed, then lexicographic id), and merge what
    the primary lacks: the fixed version from the best sibling and the
    folded advisory ids into `aliases` so nothing disappears silently.
    """
    groups: dict[str, list[OsvVuln]] = {}
    for vuln in vulns:
        key = _cve_alias(vuln) or vuln.id
        groups.setdefault(key, []).append(vuln)

    out: list[tuple[OsvVuln, str | None]] = []
    for key, group in groups.items():
        ranked = sorted(group, key=lambda v: (v.severity is None, v.fixed is None, v.id))
        primary = ranked[0]
        fixed = next((v.fixed for v in ranked if v.fixed is not None), None)
        merged_aliases = list(primary.aliases)
        for sibling in group:
            for extra in (sibling.id, *sibling.aliases):
                if extra != primary.id and extra not in merged_aliases:
                    merged_aliases.append(extra)
        if fixed != primary.fixed or merged_aliases != primary.aliases:
            primary = primary.model_copy(update={"fixed": fixed, "aliases": merged_aliases[:20]})
        out.append((primary, key if _CVE_RE.match(key) else None))
    return out


async def _gather_keyed[T](
    keys: list[str],
    fn: Callable[[str], Awaitable[T]],
    *,
    concurrency: int,
    warm_first: bool,
) -> dict[str, T | Exception]:
    """Run `fn` once per key; exceptions are captured per key, not raised.

    `warm_first` runs the first key alone before the fan-out so a feed with a
    lazily-downloaded local cache is primed exactly once.
    """
    results: dict[str, T | Exception] = {}
    if not keys:
        return results
    remaining = keys
    if warm_first:
        first = keys[0]
        try:
            results[first] = await fn(first)
        except Exception as exc:  # re-raised selectively by callers
            results[first] = exc
        remaining = keys[1:]

    sem = asyncio.Semaphore(concurrency)

    async def one(key: str) -> None:
        async with sem:
            try:
                results[key] = await fn(key)
            except Exception as exc:  # re-raised selectively by callers
                results[key] = exc

    await asyncio.gather(*(one(k) for k in remaining))
    return results


def _osv_query(comp: SbomComponent) -> OsvKey | SkipReason:
    """The OSV query one component maps to, or why it has none."""
    if comp.version is None:
        return SkipReason.NO_VERSION
    if comp.ecosystem is None:
        return SkipReason.NO_ECOSYSTEM
    if comp.ecosystem not in _OSV_ECOSYSTEMS:
        return SkipReason.UNSUPPORTED_ECOSYSTEM
    # The name is computed here, once: a purl that names no OSV package is a
    # gap, never a lookup under the bare SBOM name.
    osv_name = osv_package_name(comp.name, comp.purl)
    if osv_name is None:
        return SkipReason.NO_PACKAGE_IDENTITY
    return (osv_name, cast(OsvEcosystem, comp.ecosystem), comp.version)


def _partition(
    components: list[SbomComponent],
) -> tuple[list[tuple[SbomComponent, OsvKey]], list[SkippedComponent]]:
    eligible: list[tuple[SbomComponent, OsvKey]] = []
    skipped: list[SkippedComponent] = []
    for comp in components:
        query = _osv_query(comp)
        if isinstance(query, SkipReason):
            skipped.append(
                SkippedComponent(
                    name=comp.name,
                    version=comp.version,
                    ecosystem=comp.ecosystem,
                    reason=query,
                )
            )
        else:
            eligible.append((comp, query))
    return eligible, skipped


def _is_availability_failure(exc: OsvError) -> bool:
    """True when the failure says OSV itself is unavailable, not that it
    could not serve one package.

    Decided by type alone: a transport error or timeout, a 5xx, a 429. Any
    other 4xx, an answer from another host and a malformed payload are
    failures of that one lookup.
    """
    return isinstance(exc, OsvConnectionError | OsvServerError | OsvRateLimitError)


async def _lookup_all(
    keys: list[OsvKey], *, concurrency: int
) -> dict[OsvKey, OsvScanResult | OsvError]:
    """Run one OSV lookup per key; a failed lookup is captured, not raised.

    Raises OsvError as soon as OSV_BREAKER_THRESHOLD lookups in a row (in
    completion order) fail for availability reasons: lookups in flight are
    cancelled and the rest never start. Without that an outage is only
    known once every key has exhausted its retries. How soon it trips
    depends on how OSV fails: about ten seconds on a refused connection or
    a 5xx (three attempts with 1 s and 2 s backoff, three waves of lookups
    at concurrency 8), up to about three minutes when OSV does not answer
    at all (each attempt then waits out the 15 s timeout).
    """
    results: dict[OsvKey, OsvScanResult | OsvError] = {}
    queue = iter(keys)
    streak = 0
    tripped = False

    async def worker() -> None:
        nonlocal streak, tripped
        for key in queue:
            if tripped:
                return
            try:
                results[key] = await osv_lookup(*key)
            except OsvError as exc:
                results[key] = exc
                if not _is_availability_failure(exc):
                    streak = 0
                    continue
                streak += 1
                if streak >= OSV_BREAKER_THRESHOLD:
                    tripped = True
                    raise OsvError(
                        f"{OSV_BREAKER_THRESHOLD} lookups in a row failed, the last with: {exc}"
                    ) from exc
            else:
                streak = 0

    workers = [asyncio.create_task(worker()) for _ in range(min(concurrency, len(keys)))]
    try:
        await asyncio.gather(*workers)
    except BaseException:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        raise
    return results


def _epss_coverage(result: EpssScore | Exception | None) -> FeedCoverage:
    if result is None:
        return FeedCoverage.NOT_APPLICABLE
    if isinstance(result, Exception):
        return FeedCoverage.ERROR
    if result.status is EpssStatus.FOUND:
        return FeedCoverage.OK
    if result.status is EpssStatus.NOT_FOUND:
        return FeedCoverage.NOT_FOUND
    return FeedCoverage.ERROR


def _exploit_coverage(
    result: ExploitCheck | Exception | None,
    *,
    cve_id: str | None,
    skipped_kev_act: bool,
) -> FeedCoverage:
    if cve_id is None:
        return FeedCoverage.NOT_APPLICABLE
    if skipped_kev_act:
        return FeedCoverage.SKIPPED
    if isinstance(result, Exception) or result is None:
        return FeedCoverage.ERROR
    # The tool no longer raises for one failing source: it reports per arm.
    # An arm in ERROR is a coverage gap even when the other arm found
    # something; an arm SKIPPED by configuration (no GITHUB_TOKEN) is honest
    # partial coverage.
    if not result.arms_conclusive():
        return FeedCoverage.ERROR
    if result.github is ExploitArmStatus.SKIPPED:
        return FeedCoverage.DEGRADED
    return FeedCoverage.OK


def _build_finding(
    comp: SbomComponent,
    vuln: OsvVuln,
    cve_id: str | None,
    kev: KevCheck | None,
    epss: EpssScore | Exception | None,
    exploit: ExploitCheck | Exception | None,
    *,
    exploit_skipped: bool,
) -> GateFinding:
    severity, cvss_score = severity_from_token(vuln.severity)
    in_kev = kev.in_catalog if kev is not None else False
    epss_probability = None
    epss_percentile = None
    if isinstance(epss, EpssScore) and epss.status is EpssStatus.FOUND:
        epss_probability = epss.probability
        epss_percentile = epss.percentile
    exploits_public = isinstance(exploit, ExploitCheck) and exploit.has_public_exploit

    signals = SsvcSignals(
        in_kev=in_kev,
        known_ransomware=kev.known_ransomware_use if kev is not None else None,
        exploit_public=exploits_public,
        epss_probability=epss_probability,
        epss_percentile=epss_percentile,
        severity=severity,
    )
    decision, rule = decide_for_signals(signals)

    reference_url = (
        f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        if cve_id is not None
        else f"https://osv.dev/vulnerability/{vuln.id}"
    )
    coverage = FindingCoverage(
        kev=FeedCoverage.OK if cve_id is not None else FeedCoverage.NOT_APPLICABLE,
        epss=_epss_coverage(epss),
        exploits=_exploit_coverage(exploit, cve_id=cve_id, skipped_kev_act=exploit_skipped),
    )
    # comp.version is non-None for every eligible component by construction.
    return GateFinding(
        component_name=comp.name,
        component_version=comp.version or "",
        component_ecosystem=comp.ecosystem or "",
        component_purl=comp.purl,
        osv_id=vuln.id,
        cve_id=cve_id,
        aliases=vuln.aliases,
        summary=vuln.summary,
        severity=severity,
        cvss_score=cvss_score,
        fixed_version=vuln.fixed,
        reference_url=reference_url,
        in_kev=in_kev,
        kev_due_date=kev.due_date if kev is not None else None,
        known_ransomware_use=kev.known_ransomware_use if kev is not None else None,
        exploits_public=exploits_public,
        epss_probability=epss_probability,
        epss_percentile=epss_percentile,
        decision=decision,
        rule=rule,
        coverage=coverage,
    )


def _evaluate_policy(
    findings: list[GateFinding],
    skipped: list[SkippedComponent],
    rejected: int,
    advisories_truncated: int,
    *,
    fail_on: FailOn,
    strict: bool,
) -> GatePolicy:
    # Everything the gate could not see: components it never scanned (any
    # skip reason), source entries the parser dropped, components whose
    # advisory list is incomplete (longer than the lookup keeps, paged, or
    # holding an advisory the lookup dropped for an unusable id), and
    # findings whose enrichment errored.
    coverage_gaps = (
        len(skipped)
        + rejected
        + advisories_truncated
        + sum(1 for f in findings if FeedCoverage.ERROR in (f.coverage.epss, f.coverage.exploits))
    )
    triggered: list[str] = []
    if fail_on != "never":
        threshold = decision_rank(_FAIL_ON_DECISION[fail_on])
        seen: set[str] = set()
        for f in findings:
            vuln_id = f.cve_id or f.osv_id
            if decision_rank(f.decision) >= threshold and vuln_id not in seen:
                seen.add(vuln_id)
                triggered.append(vuln_id)
    passed = not triggered and not (strict and coverage_gaps > 0)
    return GatePolicy(
        fail_on=fail_on,
        strict=strict,
        triggered=triggered,
        coverage_gaps=coverage_gaps,
        passed=passed,
    )


async def run_gate(
    content: str,
    *,
    fail_on: FailOn = "act",
    strict: bool = False,
    concurrency: int = 8,
) -> GateReport:
    """Scan one SBOM document and return the full gate verdict.

    Raises SbomError for an unusable SBOM, one above GATE_MAX_COMPONENTS, or
    one that listed something of which nothing was eligible for a lookup;
    KevError when the KEV catalog is unavailable; OsvError when every OSV
    lookup failed and at least one failure was an availability failure, or
    when OSV_BREAKER_THRESHOLD in a row were; OsvRefusedEveryLookupError
    when every lookup failed and none for an availability reason (all are
    infrastructure failures, not gate failures). A partial OSV failure and
    EPSS / exploit errors degrade per component / per CVE and surface in
    the report's coverage fields.
    """
    if len(content) > SBOM_MAX_CONTENT_BYTES:
        raise SbomError(
            f"SBOM content exceeds the {SBOM_MAX_CONTENT_BYTES} byte cap enforced at the "
            "tool boundary"
        )
    parsed = parse_sbom(content, gate=True, max_components=GATE_MAX_COMPONENTS)
    components, rejected, non_packages = parsed.components, parsed.rejected, parsed.non_packages
    if parsed.capped:
        # The parser stopped one component past the cap instead of building
        # everything a 5 MB document can list, so the real total is unknown.
        raise SbomError(
            f"more than {GATE_MAX_COMPONENTS:,} components (reading stopped at "
            f"{len(components):,}); split the SBOM and gate each part"
        )
    eligible, skipped = _partition(components)

    # One lookup per distinct query: the SBOM dedup keys on the component
    # name, the query does not, so many components can share one.
    queries = list(dict.fromkeys(query for _, query in eligible))
    osv_results = await _lookup_all(queries, concurrency=concurrency)

    # OSV is the only advisory source: with every lookup failed there are no
    # findings to gate on, and "no findings" would read as a pass. It is an
    # outage only if a failure says so: when OSV answered every query and
    # refused each one, it is reachable, and the run ends below as
    # OsvRefusedEveryLookupError, with the true cause.
    in_order = [osv_results[query] for query in queries]
    osv_failures = [r for r in in_order if isinstance(r, OsvError)]
    if queries and len(osv_failures) == len(queries):
        outage = next((r for r in osv_failures if _is_availability_failure(r)), None)
        if outage is not None:
            raise outage

    scanned: list[tuple[SbomComponent, OsvScanResult]] = []
    for comp, query in eligible:
        result = osv_results[query]
        if isinstance(result, OsvScanResult):
            scanned.append((comp, result))
        else:
            skipped.append(
                SkippedComponent(
                    name=comp.name,
                    version=comp.version,
                    ecosystem=comp.ecosystem,
                    reason=SkipReason.OSV_ERROR,
                    detail=str(result)[:500],
                )
            )

    # The document listed something (components, entries the parser
    # rejected, nodes set aside as non-packages) and not one component was
    # scanned: an image SBOM of OS packages only, a lockfile of another
    # ecosystem passed by mistake, an SBOM with no versions, a scan of the
    # wrong directory. A verdict over nothing is not a pass. Only a
    # document that lists nothing at all goes on, and passes.
    if not scanned and (components or rejected or non_packages):
        by_reason = Counter(s.reason for s in skipped)
        reasons = ", ".join(f"{r}={by_reason[r]}" for r in SkipReason if by_reason[r])
        counts = (
            f"components: {len(components):,}{f' ({reasons})' if reasons else ''}, "
            f"rejected entries: {rejected:,}, non-package nodes: {non_packages:,}"
        )
        if osv_failures:
            # There were lookups and none answered with a result. An
            # availability failure among them raised above, so OSV was
            # reachable and refused each query: the SBOM is not what is
            # wrong, and the line has to say so. The error text comes from
            # the network: one line, capped.
            last = " ".join(str(osv_failures[-1]).split())[:500]
            raise OsvRefusedEveryLookupError(
                f"OSV refused every lookup (last: {last}); nothing could be scanned; {counts}"
            )
        raise SbomError(f"nothing in it could be scanned; {counts}")

    # (component, advisory, cve alias) triples plus the unique CVE set that
    # actually needs enrichment - advisories are folded per component first
    # (GHSA/PYSEC mirrors of one CVE become one finding) and each feed is
    # asked once per CVE no matter how many components share it.
    triples: list[tuple[SbomComponent, OsvVuln, str | None]] = []
    unique_cves: list[str] = []
    seen_cves: set[str] = set()
    for comp, result in scanned:
        for vuln, cve_id in _dedupe_advisories(result.vulnerabilities):
            triples.append((comp, vuln, cve_id))
            if cve_id is not None and cve_id not in seen_cves:
                seen_cves.add(cve_id)
                unique_cves.append(cve_id)

    kev_results = await _gather_keyed(
        unique_cves, kev_check, concurrency=concurrency, warm_first=True
    )
    for outcome in kev_results.values():
        if isinstance(outcome, Exception):
            raise outcome

    epss_results: dict[str, EpssScore | Exception] = {}
    raw_epss = await _gather_keyed(
        unique_cves, epss_score, concurrency=concurrency, warm_first=False
    )
    for cve_id, epss_outcome in raw_epss.items():
        if isinstance(epss_outcome, Exception) and not isinstance(epss_outcome, EpssError):
            raise epss_outcome
        epss_results[cve_id] = epss_outcome

    kev_act = {
        cve_id
        for cve_id, outcome in kev_results.items()
        if isinstance(outcome, KevCheck) and outcome.in_catalog
    }
    exploit_targets = [c for c in unique_cves if c not in kev_act]
    exploit_results: dict[str, ExploitCheck | Exception] = {}
    raw_exploits = await _gather_keyed(
        exploit_targets, exploit_check, concurrency=concurrency, warm_first=True
    )
    for cve_id, exploit_outcome in raw_exploits.items():
        if isinstance(exploit_outcome, Exception) and not isinstance(
            exploit_outcome, ExploitsError
        ):
            raise exploit_outcome
        exploit_results[cve_id] = exploit_outcome

    findings: list[GateFinding] = []
    for comp, vuln, cve_id in triples:
        kev = None
        if cve_id is not None:
            kev_outcome = kev_results[cve_id]
            kev = kev_outcome if isinstance(kev_outcome, KevCheck) else None
        findings.append(
            _build_finding(
                comp,
                vuln,
                cve_id,
                kev,
                epss_results.get(cve_id) if cve_id is not None else None,
                exploit_results.get(cve_id) if cve_id is not None else None,
                exploit_skipped=cve_id in kev_act,
            )
        )

    # Every signal above was read from a typed tool result (or is an honest
    # absence recorded in `coverage`); nothing on this path comes from a model,
    # so the verdict's basis is evidence by construction.
    ssvc = assess_from_signals(
        (
            (
                f.cve_id or f.osv_id,
                SsvcSignals(
                    in_kev=f.in_kev,
                    known_ransomware=f.known_ransomware_use,
                    exploit_public=f.exploits_public,
                    epss_probability=f.epss_probability,
                    epss_percentile=f.epss_percentile,
                    severity=f.severity,
                ),
            )
            for f in findings
        ),
        basis=SsvcBasis.EVIDENCE,
    )
    # osv_lookup keeps the first advisories of a long list, reads one page,
    # and drops an advisory whose id is not a usable identifier: what it left
    # out for a component was never judged.
    advisories_truncated = sum(1 for _, result in scanned if result.truncated)
    policy = _evaluate_policy(
        findings, skipped, rejected, advisories_truncated, fail_on=fail_on, strict=strict
    )

    return GateReport(
        sbom_format=parsed.format,
        components_total=len(components),
        components_scanned=len(scanned),
        rejected_count=rejected,
        non_package_count=non_packages,
        advisories_truncated_count=advisories_truncated,
        skipped=skipped,
        findings=findings,
        ssvc=ssvc,
        policy=policy,
        tool_version=package_version(),
    )
