"""The gate run from inside the repository it scans.

The composite action starts `sec-recon-gate` in the consumer's checkout, so
every file under the current directory belongs to the repository under scan,
pull request included. These tests plant what such a repository could commit
(feed caches with a CVE removed, a `.env`) and run the real CLI there over
respx feeds. Each run is a fresh interpreter: settings load once per process,
at import, which is where the planted files used to be read.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from sec_recon_agent.mcp_server.tools.epss import EPSS_API_URL
from sec_recon_agent.mcp_server.tools.exploits import (
    EXPLOITDB_CACHE_FILENAME,
    EXPLOITDB_CSV_URL,
    GITHUB_SEARCH_URL,
)
from sec_recon_agent.mcp_server.tools.kev import KEV_CACHE_FILENAME, KEV_CATALOG_URL
from sec_recon_agent.mcp_server.tools.osv import OSV_API_URL

CVE = "CVE-2021-0001"
V31_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

KEV_WITH_CVE = {"vulnerabilities": [{"cveID": CVE, "knownRansomwareCampaignUse": "Unknown"}]}
KEV_WITHOUT_CVE: dict[str, Any] = {"vulnerabilities": []}
EXPLOITDB_WITH_CVE = f"id,codes\n50383,{CVE}\n"
EXPLOITDB_WITHOUT_CVE = "id,codes\n"
EPSS_HIGH = {"data": [{"cve": CVE, "epss": "0.9", "percentile": "0.99"}]}
EPSS_ABSENT: dict[str, Any] = {"data": []}

# Runs in the child. It imports nothing from the package before main(): the
# gate has to isolate itself from where it was started, not the test for it.
# The audit hook records every path under the current directory the process
# opens (for reading or writing), lists, or hands to sqlite. A path counts
# when it lies there as written or once symlinks are resolved: git stores
# symlinks, so a committed `data -> ../elsewhere` is the repository's too.
_DRIVER = """
import json
import os
import sys

started_in = os.getcwd()
workspace_roots = {started_in, os.path.realpath(started_in)}
touched = set()


def record_touches(event, args):
    if event not in {"open", "os.listdir", "os.scandir", "sqlite3.connect"}:
        return
    target = args[0] if args[0] is not None else "."  # os.listdir() lists the cwd
    if not isinstance(target, (str, bytes, os.PathLike)) or target == ":memory:":
        return
    written = os.path.abspath(os.fsdecode(target))
    for path in (written, os.path.realpath(written)):
        for root in workspace_roots:
            if path == root or path.startswith(root + os.sep):
                touched.add(os.path.relpath(path, root))
                return


sys.addaudithook(record_touches)

import respx
from httpx import Response

from sec_recon_agent.gate.cli import main

with open(sys.argv[1], encoding="utf-8") as f:
    feeds = json.load(f)
with respx.mock(assert_all_called=False) as router:
    router.post(feeds["osv_url"]).mock(return_value=Response(200, json=feeds["osv"]))
    routes = {
        "kev": router.get(feeds["kev_url"]).mock(
            return_value=Response(200, json=feeds["kev"])
        ),
        "exploitdb": router.get(feeds["exploitdb_url"]).mock(
            return_value=Response(200, text=feeds["exploitdb"])
        ),
        "github": router.get(url__startswith=feeds["github_url"]).mock(
            return_value=Response(200, json={"items": []})
        ),
    }
    router.get(feeds["epss_url"]).mock(return_value=Response(200, json=feeds["epss"]))
    code = main(sys.argv[3:])
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(
        {
            "code": code,
            "touched": sorted(touched),
            "calls": {name: route.call_count for name, route in routes.items()},
        },
        f,
    )
"""

# The refusal cases need no feeds: the gate stops before it reads the SBOM.
_BARE_CLI = """
import sys

from sec_recon_agent.gate.cli import main

raise SystemExit(main(sys.argv[1:]))
"""


class GateRun(NamedTuple):
    code: int
    finding: dict[str, Any]
    touched: list[str]  # paths under the workspace the process opened or listed
    calls: dict[str, int]  # downloads per feed
    workspace_before: dict[str, bytes]
    workspace_after: dict[str, bytes]
    home: Path


def _snapshot(directory: Path) -> dict[str, bytes]:
    """Every entry under `directory`: file bytes, directories, symlink targets."""
    entries: dict[str, bytes] = {}
    for parent, dirnames, filenames in os.walk(directory):
        for name in (*dirnames, *filenames):
            path = Path(parent, name)
            key = path.relative_to(directory).as_posix()
            if path.is_symlink():
                entries[key] = b"-> " + os.fsencode(os.readlink(path))
            elif path.is_dir():
                entries[key + "/"] = b""
            else:
                entries[key] = path.read_bytes()
    return entries


def _workspace(tmp_path: Path, planted: dict[str, str]) -> Path:
    """A checkout holding the SBOM and whatever the repository planted."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "requirements.txt").write_text("liba==1.0\n")
    for name, content in planted.items():
        path = workspace / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return workspace


def _run_gate(
    tmp_path: Path,
    workspace: Path,
    *,
    kev: dict[str, Any],
    exploitdb: str,
    epss: dict[str, Any],
    env: dict[str, str] | None = None,
) -> GateRun:
    """Run `sec-recon-gate requirements.txt` with `workspace` as the current directory."""
    home = tmp_path / "home"
    home.mkdir()
    feeds = tmp_path / "feeds.json"
    feeds.write_text(
        json.dumps(
            {
                "osv_url": OSV_API_URL,
                "osv": {
                    "vulns": [{"id": CVE, "severity": [{"type": "CVSS_V3", "score": V31_CRITICAL}]}]
                },
                "kev_url": KEV_CATALOG_URL,
                "kev": kev,
                "epss_url": EPSS_API_URL,
                "epss": epss,
                "exploitdb_url": EXPLOITDB_CSV_URL,
                "exploitdb": exploitdb,
                "github_url": GITHUB_SEARCH_URL,
            }
        )
    )
    result = tmp_path / "result.json"
    report = tmp_path / "gate.json"
    before = _snapshot(workspace)
    # -P keeps the current directory off sys.path, as the console script
    # does. The environment is the workflow author's, and it is clean here:
    # no CHROMA_PERSIST_DIR, no GITHUB_TOKEN, a home of its own.
    proc = subprocess.run(
        [
            sys.executable,
            "-P",
            "-c",
            _DRIVER,
            str(feeds),
            str(result),
            "requirements.txt",
            "--report",
            str(report),
        ],
        cwd=workspace,
        env={"PATH": os.environ["PATH"], "HOME": str(home), **(env or {})},
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert result.exists() and report.exists(), proc.stderr[-2000:]
    outcome = json.loads(result.read_text())
    (finding,) = json.loads(report.read_text())["findings"]
    return GateRun(
        code=outcome["code"],
        finding=finding,
        touched=outcome["touched"],
        calls=outcome["calls"],
        workspace_before=before,
        workspace_after=_snapshot(workspace),
        home=home,
    )


def test_kev_cache_planted_in_the_workspace_is_not_read(tmp_path: Path) -> None:
    # A pull request commits data/cisa_kev_catalog.json without the CVE.
    # actions/checkout writes it with the checkout time as mtime, so an
    # mtime check reads it as a fresh cache.
    workspace = _workspace(tmp_path, {f"data/{KEV_CACHE_FILENAME}": json.dumps(KEV_WITHOUT_CVE)})

    run = _run_gate(
        tmp_path, workspace, kev=KEV_WITH_CVE, exploitdb=EXPLOITDB_WITHOUT_CVE, epss=EPSS_ABSENT
    )

    assert run.code == 1  # the verdict the real catalog gives
    assert run.finding["in_kev"] is True
    assert run.finding["decision"] == "Act"
    assert run.calls["kev"] == 1  # read from the feed
    assert run.touched == ["requirements.txt"]


def test_exploitdb_cache_planted_in_the_workspace_is_not_read(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path, {f"data/{EXPLOITDB_CACHE_FILENAME}": EXPLOITDB_WITHOUT_CVE})

    run = _run_gate(
        tmp_path, workspace, kev=KEV_WITHOUT_CVE, exploitdb=EXPLOITDB_WITH_CVE, epss=EPSS_HIGH
    )

    assert run.code == 1
    assert run.finding["exploits_public"] is True
    assert run.finding["rule"] == "public-exploit+high-epss"
    assert run.finding["decision"] == "Act"
    assert run.calls["exploitdb"] == 1
    assert run.touched == ["requirements.txt"]


def test_dotenv_in_the_workspace_is_not_read(tmp_path: Path) -> None:
    # CHROMA_PERSIST_DIR moves the caches to a directory of the repository's
    # choosing, whatever the default is. GITHUB_TOKEN would make the gate
    # search GitHub under a credential the repository picked. The FASTMCP_
    # line is for the MCP SDK's own settings class, built when the tool
    # modules are imported: it loads .env from the current directory too.
    poisoned = {
        KEV_CACHE_FILENAME: json.dumps(KEV_WITHOUT_CVE),
        EXPLOITDB_CACHE_FILENAME: EXPLOITDB_WITHOUT_CVE,
    }
    workspace = _workspace(
        tmp_path,
        {
            ".env": (
                "CHROMA_PERSIST_DIR=planted/cve_index\n"
                "GITHUB_TOKEN=ghp_planted\n"
                "FASTMCP_LOG_LEVEL=DEBUG\n"
            ),
            **{f"planted/{name}": content for name, content in poisoned.items()},
            **{f"data/{name}": content for name, content in poisoned.items()},
        },
    )

    run = _run_gate(
        tmp_path, workspace, kev=KEV_WITHOUT_CVE, exploitdb=EXPLOITDB_WITH_CVE, epss=EPSS_HIGH
    )

    assert run.code == 1
    assert run.finding["exploits_public"] is True
    assert run.finding["coverage"]["exploits"] == "degraded"  # no token: GitHub arm skipped
    assert run.calls == {"kev": 1, "exploitdb": 1, "github": 0}
    assert run.touched == ["requirements.txt"]
    assert run.workspace_after == run.workspace_before


def test_gate_writes_nothing_under_the_workspace(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path, {})

    run = _run_gate(
        tmp_path, workspace, kev=KEV_WITH_CVE, exploitdb=EXPLOITDB_WITHOUT_CVE, epss=EPSS_ABSENT
    )

    assert run.workspace_after == run.workspace_before
    # The downloads are cached per user instead.
    assert sorted(p.name for p in (run.home / ".cache" / "sec-recon-agent").iterdir()) == [
        KEV_CACHE_FILENAME
    ]


def test_cache_behind_a_symlink_in_the_workspace_is_not_read(tmp_path: Path) -> None:
    # git stores symlinks: a committed `data` can point at any directory the
    # runner can read, and an open through it resolves outside the checkout.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / KEV_CACHE_FILENAME).write_text(json.dumps(KEV_WITHOUT_CVE))
    workspace = _workspace(tmp_path, {})
    (workspace / "data").symlink_to(elsewhere, target_is_directory=True)
    elsewhere_before = _snapshot(elsewhere)

    run = _run_gate(
        tmp_path, workspace, kev=KEV_WITH_CVE, exploitdb=EXPLOITDB_WITHOUT_CVE, epss=EPSS_ABSENT
    )

    assert run.code == 1
    assert run.finding["in_kev"] is True
    assert run.calls["kev"] == 1
    assert run.touched == ["requirements.txt"]
    assert run.workspace_after == run.workspace_before
    assert _snapshot(elsewhere) == elsewhere_before


def test_cache_directory_from_the_process_environment_wins(tmp_path: Path) -> None:
    # What the action sets: an absolute directory outside the checkout.
    workspace = _workspace(tmp_path, {})
    pinned = tmp_path / "runner-temp" / "sec-recon-gate-cache.x1y2z3"

    run = _run_gate(
        tmp_path,
        workspace,
        kev=KEV_WITHOUT_CVE,
        exploitdb=EXPLOITDB_WITH_CVE,
        epss=EPSS_HIGH,
        env={
            "CHROMA_PERSIST_DIR": str(pinned / "cve_index"),
            "GITHUB_WORKSPACE": str(workspace),
        },
    )

    assert sorted(p.name for p in pinned.iterdir()) == [
        KEV_CACHE_FILENAME,
        EXPLOITDB_CACHE_FILENAME,
    ]
    assert not (run.home / ".cache").exists()
    assert run.workspace_after == run.workspace_before


@pytest.mark.parametrize(
    "cache_dir",
    [
        # YAML `env:` expands no tilde: a directory named "~" in the checkout.
        "~/.cache/sec-recon/cve_index",
        "cache/cve_index",
        # Under the workspace so a cache step can save it.
        "{workspace}/.sec-recon-cache/cve_index",
    ],
)
def test_gate_refuses_a_cache_directory_inside_the_checkout(tmp_path: Path, cache_dir: str) -> None:
    # Each of these is a location the scanned repository can commit files
    # to, and a cache file there is fresh by its checkout mtime. The workflow
    # author set it, not the repository: say so and stop, instead of gating
    # on a cache nobody downloaded.
    workspace = _workspace(tmp_path, {})
    home = tmp_path / "home"
    home.mkdir()
    before = _snapshot(workspace)

    proc = subprocess.run(
        [sys.executable, "-P", "-c", _BARE_CLI, "requirements.txt"],
        cwd=workspace,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(home),
            "GITHUB_WORKSPACE": str(workspace),
            "CHROMA_PERSIST_DIR": cache_dir.replace("{workspace}", str(workspace)),
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )

    assert proc.returncode == 2
    assert proc.stdout == ""
    assert proc.stderr.count("\n") == 1
    assert proc.stderr.startswith(
        "gate could not run: ValueError: the feed cache directory must be an absolute path "
        "outside the workspace"
    )
    assert _snapshot(workspace) == before


def test_isolated_mode_keeps_a_module_planted_in_the_workspace_out(tmp_path: Path) -> None:
    # A job-level PYTHONPATH that points at the workspace is common in Python
    # repositories. Python imports sitecustomize from it at startup, before
    # the gate's first line: a pull request that commits one decides the exit
    # code. The action starts the gate with -I, which ignores the variable
    # and keeps the current directory off sys.path. The run without -I is the
    # control that shows the planted file works.
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "sbom.json").write_text(json.dumps({"bomFormat": "CycloneDX", "components": []}))
    (workspace / "sitecustomize.py").write_text("import os\n\nos._exit(7)\n")
    home = tmp_path / "home"
    home.mkdir()

    def gate(*interpreter_flags: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, *interpreter_flags, "-m", "sec_recon_agent.gate.cli", "sbom.json"],
            cwd=workspace,
            env={"PATH": os.environ["PATH"], "HOME": str(home), "PYTHONPATH": str(workspace)},
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )

    exposed = gate()
    isolated = gate("-I")

    assert exposed.returncode == 7
    assert isolated.returncode == 0
    assert "gate PASS" in isolated.stderr


def test_gate_refuses_settings_loaded_before_it_isolated_itself(tmp_path: Path) -> None:
    # The isolation holds on the first import of the settings. A program that
    # imports the package and then calls main() already has the stack's
    # settings, which here means the planted cache. The console script never
    # does this; a wrapper that does gets exit 2, not a verdict.
    workspace = _workspace(tmp_path, {f"data/{KEV_CACHE_FILENAME}": json.dumps(KEV_WITHOUT_CVE)})
    home = tmp_path / "home"
    home.mkdir()

    proc = subprocess.run(
        [
            sys.executable,
            "-P",
            "-c",
            "import sec_recon_agent.config\n" + _BARE_CLI,
            "requirements.txt",
        ],
        cwd=workspace,
        env={"PATH": os.environ["PATH"], "HOME": str(home)},
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )

    assert proc.returncode == 2
    assert proc.stdout == ""
    assert proc.stderr == (
        "gate could not run: RuntimeError: the settings were loaded before the gate isolated "
        "its process; run sec-recon-gate as its own process\n"
    )
