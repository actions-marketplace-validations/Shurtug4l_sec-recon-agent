"""`sec-recon-gate` CLI: deterministic SBOM gate for CI.

Thin shell over gate/runner.py - the only impure inputs (clock for the
OpenVEX timestamp, file/stdin I/O, event loop) live here.

Exit codes:
    0  gate passed (no finding met the fail-on threshold; under --strict,
       no coverage gap either)
    1  gate failed on policy (findings at/above threshold, or coverage
       gaps under --strict: unscanned components, rejected source entries,
       truncated advisory lists, errored enrichment feeds)
    2  the gate could not run (bad usage, unreadable input, unusable SBOM,
       an SBOM above the component cap or with nothing scannable in it, KEV
       catalog unavailable, OSV unavailable, OSV refusing every lookup, a
       failed import, any other unexpected error) - deliberately distinct
       from 1 so a CI job can tell "the dependency tree is bad" from "the
       gate could not run".

Only the standard library is imported at module level. Everything else
(the runner, the renderers and the tool chain behind them) is imported
inside the function the catch-all guards, so a broken dependency exits 2
with one line. What this module cannot cover is a failure before main()
is reached (the interpreter cannot import the package at all): Python
exits 1 with a traceback there, and the composite action maps an exit 1
that left no report file to 2.
"""

import argparse
import asyncio
import json
import os
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from sec_recon_agent.gate.models import FailOn, GateReport

_FAIL_ON_CHOICES = ("act", "attend", "track-star", "never")


def _read_sbom(path_arg: str) -> tuple[str, str]:
    """Return (content, default artifact uri)."""
    if path_arg == "-":
        return sys.stdin.read(), "sbom"
    path = Path(path_arg)
    return path.read_text(), path.as_posix()


def _emit(doc: dict[str, object], out_arg: str | None) -> None:
    text = json.dumps(doc, indent=2)
    if out_arg:
        Path(out_arg).write_text(text + "\n")
    else:
        print(text)


def _summary_line(report: "GateReport") -> str:
    from sec_recon_agent.gate.models import SkipReason

    verdict = "PASS" if report.policy.passed else "FAIL"
    triggered = (
        f"; triggered: {', '.join(report.policy.triggered)}" if report.policy.triggered else ""
    )
    by_reason = Counter(s.reason for s in report.skipped)
    skipped = (
        "; skipped: " + ", ".join(f"{r}={by_reason[r]}" for r in SkipReason if by_reason[r])
        if by_reason
        else ""
    )
    rejected = f"; rejected: {report.rejected_count}" if report.rejected_count else ""
    truncated = (
        f"; advisories truncated: {report.advisories_truncated_count}"
        if report.advisories_truncated_count
        else ""
    )
    gaps = f"; coverage gaps: {report.policy.coverage_gaps}" if report.policy.coverage_gaps else ""
    return (
        f"gate {verdict} (fail-on {report.policy.fail_on}): "
        f"{len(report.findings)} findings across "
        f"{report.components_scanned}/{report.components_total} components; "
        f"SSVC {report.ssvc.decision}{triggered}{skipped}{rejected}{truncated}{gaps}"
    )


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except Exception as exc:
        # Exit 1 is the published code for a policy failure; an uncaught
        # exception would exit 1 too and be read as one. One line, no
        # traceback: stderr of a CI step is read by people.
        detail = " ".join(str(exc).split())[:500]
        suffix = f": {detail}" if detail else ""
        print(f"gate could not run: {type(exc).__name__}{suffix}", file=sys.stderr)
        return 2


def _main(argv: list[str] | None) -> int:
    # Before the imports below: they load sec_recon_agent.config, which reads
    # this once, at import, and then takes neither a .env nor a default cache
    # location from the current directory, where the scanned repository's
    # files are. The name is config.GATE_PROCESS_ENV, spelled out because
    # importing it would load the settings first.
    os.environ["SEC_RECON_GATE_PROCESS"] = "1"
    # The tool modules register on the FastMCP instance, which is built when
    # they are imported and whose own settings class loads .env from the
    # current directory as well.
    from mcp.server.fastmcp.server import Settings as FastMcpSettings

    FastMcpSettings.model_config["env_file"] = None

    # Imported here, under main()'s catch-all: these pull in the whole tool
    # chain, and a dependency that fails to import must exit 2, not leave a
    # traceback and the exit 1 that means "policy failure".
    from sec_recon_agent import config
    from sec_recon_agent.export.openvex import DEFAULT_AUTHOR, ProductIdentityError
    from sec_recon_agent.gate.render import gate_to_openvex, gate_to_sarif, openvex_excluded
    from sec_recon_agent.gate.runner import OsvRefusedEveryLookupError, run_gate
    from sec_recon_agent.mcp_server.errors import KevError, OsvError, SbomError

    # The marker only works on the first import of the settings. A program
    # that imported them before calling main() holds the stack's: .env and
    # ./data from the current directory. Gating on those is what this
    # function exists to prevent, so it stops here.
    if not config.LOADED_AS_GATE:
        raise RuntimeError(
            "the settings were loaded before the gate isolated its process; "
            "run sec-recon-gate as its own process"
        )

    parser = argparse.ArgumentParser(
        prog="sec-recon-gate",
        description=(
            "Deterministic, no-LLM SBOM gate: OSV advisories enriched with "
            "KEV/EPSS/exploit signals, prioritized with SSVC."
        ),
    )
    parser.add_argument("sbom", nargs="?", default="-", help="SBOM path, or - for stdin")
    parser.add_argument(
        "--fail-on",
        choices=_FAIL_ON_CHOICES,
        default="act",
        help="minimum SSVC decision that fails the gate (default: act)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help=(
            "also fail the gate on coverage gaps: components that were not scanned, "
            "SBOM entries the parser rejected, incomplete advisory lists, "
            "enrichment feeds that errored"
        ),
    )
    parser.add_argument(
        "--report", default=None, help="write the GateReport JSON here instead of stdout"
    )
    parser.add_argument("--sarif", default=None, help="also write SARIF 2.1.0 to this path")
    parser.add_argument("--openvex", default=None, help="also write OpenVEX v0.2.0 to this path")
    parser.add_argument(
        "--artifact-uri",
        default=None,
        help="repo-relative path GitHub attaches alerts to (default: the SBOM path)",
    )
    parser.add_argument("--author", default=DEFAULT_AUTHOR, help="OpenVEX document author IRI")
    args = parser.parse_args(argv)

    try:
        content, default_uri = _read_sbom(args.sbom)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"unreadable SBOM: {exc}", file=sys.stderr)
        return 2

    fail_on = cast("FailOn", args.fail_on.replace("-", "_"))
    try:
        report = asyncio.run(run_gate(content, fail_on=fail_on, strict=args.strict))
    except SbomError as exc:
        print(f"unusable SBOM: {exc}", file=sys.stderr)
        return 2
    except KevError as exc:
        print(f"KEV catalog unavailable, refusing to gate blind: {exc}", file=sys.stderr)
        return 2
    except OsvError as exc:
        print(f"OSV unreachable, refusing to gate blind: {exc}", file=sys.stderr)
        return 2
    except OsvRefusedEveryLookupError as exc:
        # OSV answered and refused every query. The message is the whole
        # line, cause first: neither prefix above would be true of it.
        print(exc, file=sys.stderr)
        return 2

    _emit(report.model_dump(mode="json"), args.report)

    if args.sarif:
        doc = gate_to_sarif(report, artifact_uri=args.artifact_uri or default_uri)
        _emit(doc, args.sarif)
    if args.openvex:
        try:
            vex = gate_to_openvex(report, timestamp=datetime.now(UTC), author=args.author)
        except ProductIdentityError as exc:
            print(f"openvex skipped: {exc}", file=sys.stderr)
        else:
            _emit(vex, args.openvex)
            excluded = openvex_excluded(report)
            if excluded:
                print(
                    f"openvex: {len(excluded)} finding(s) excluded for missing product "
                    f"identity: {', '.join(excluded)}",
                    file=sys.stderr,
                )

    print(_summary_line(report), file=sys.stderr)
    return 0 if report.policy.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
