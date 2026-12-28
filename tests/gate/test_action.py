"""The composite action's gate step: how the CLI's exit code is reported.

The step's script is run exactly as written in action.yml, with a stand-in
for the venv's interpreter, which the step starts the gate with. What it
pins: the step reports 0 or 1 only when the gate got far enough to write its
report, and everything else is 2, "the gate could not run". The consumer's
workspace is the checkout of the repository under scan: the tests also pin
that the gate is installed outside it, that uv reads no configuration, and
that the feed caches live outside it.
"""

import os
import re
import stat
import subprocess
import tomllib
from pathlib import Path
from typing import Any, NamedTuple

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]

# Stand-ins for the interpreter that runs the gate. Each records its arguments, one per
# line, and the cache location it was started with, and finds the --report
# path the step passes, as the real CLI would.
_RECORD_ARGS = (
    'printf "%s\\n" "$@" > "$RUNNER_TEMP/gate-args"\n'
    'printf "%s" "$CHROMA_PERSIST_DIR" > "$RUNNER_TEMP/gate-chroma-dir"\n'
)
_FIND_REPORT = 'while [ $# -gt 0 ]; do [ "$1" = "--report" ] && report="$2"; shift; done\n'
_WRITES_REPORT = _RECORD_ARGS + _FIND_REPORT + 'echo "{}" > "$report"\n'
_CRASH = 'echo "Traceback (most recent call last):" >&2\nexit 1\n'


class StepRun(NamedTuple):
    code: int
    outputs: dict[str, str]
    stderr: str
    gate_args: list[str] | None  # None when the gate was never started
    chroma_dir: Path | None  # the CHROMA_PERSIST_DIR the gate was started with


def _steps() -> list[dict[str, Any]]:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    steps = action["runs"]["steps"]
    assert isinstance(steps, list)
    return steps


def _gate_step() -> dict[str, Any]:
    (step,) = [s for s in _steps() if s.get("id") == "gate"]
    return step


def _gate_step_script() -> str:
    script = _gate_step()["run"]
    assert isinstance(script, str)
    return script


def _setup_uv_step() -> dict[str, Any]:
    (step,) = [s for s in _steps() if s.get("uses", "").startswith("astral-sh/setup-uv@")]
    return step


def _install_step() -> dict[str, Any]:
    (step,) = [s for s in _steps() if re.search(r"(?m)^\s*uv\s", s.get("run", ""))]
    return step


def test_the_gate_is_installed_from_the_action_directory_not_the_workspace() -> None:
    """A composite step runs in the workspace unless told otherwise, and the
    workspace is the checkout of the repository under scan. The setup action
    looks for uv.toml and pyproject.toml in its working directory, and so
    does uv. Only the gate step needs the workspace: sbom-path is relative
    to it."""
    action_directory = "${{ github.action_path }}"

    assert _setup_uv_step()["with"]["working-directory"] == action_directory
    assert _install_step()["working-directory"] == action_directory
    assert "working-directory" not in _gate_step()


def test_uv_takes_no_configuration_and_no_cache_from_its_surroundings() -> None:
    """uv reads uv.toml and [tool.uv] from the current directory: a file
    committed to the scanned repository picked the package index the build
    backend was then fetched from, with no hash. A cache directory exported
    earlier in the job could hand it a prepared wheel the same way."""
    install = _install_step()

    assert _setup_uv_step()["env"]["UV_NO_CONFIG"] == "1"
    assert install["env"]["UV_NO_CONFIG"] == "1"
    assert install["env"]["UV_NO_CACHE"] == "1"
    assert "uv venv --no-project " in install["run"]


def test_install_step_drops_a_python_path_set_for_the_job() -> None:
    """A job-level PYTHONPATH that points at the workspace is common in Python
    repositories. An interpreter uv starts for the build must not import the
    scanned repository's modules through it; empty is unset to Python."""
    assert _install_step()["env"]["PYTHONPATH"] == ""


def test_venv_is_recreated_when_the_action_runs_twice_in_a_job() -> None:
    """The venv path is fixed, and uv refuses to create a venv over an
    existing one without --clear: the second use would fail at install."""
    (venv_line,) = re.findall(r"(?m)^\s*(uv venv .*)$", _install_step()["run"])

    assert " --clear " in venv_line


def test_build_backend_is_installed_from_the_lock_with_hashes() -> None:
    """Build isolation would resolve hatchling from the index at install
    time, with no hash, on every consumer run. The backend is exported from
    the lock's `build` group, installed with --require-hashes, and the
    package is then built with the backend that is already in the venv."""
    lines = re.findall(r"(?m)^\s*(uv (?:export|pip install) .*?)(?: \\)?$", _install_step()["run"])
    export_build = next(i for i, line in enumerate(lines) if "--only-group build" in line)
    install_build = next(i for i, line in enumerate(lines) if '-r "$build_reqs"' in line)
    install_package = next(
        i for i, line in enumerate(lines) if '"$ACTION_PATH"' in line and "pip install" in line
    )

    assert "--frozen" in lines[export_build]
    assert "--require-hashes" in lines[install_build]
    assert "--no-build-isolation" in lines[install_package]
    assert "--no-deps" in lines[install_package]
    assert "--offline" in lines[install_package]
    assert export_build < install_build < install_package


def test_build_backend_pin_is_the_one_the_lock_group_holds() -> None:
    """Two places name the backend: [build-system] for every other build of
    the package, the `build` group for the lock the action installs from.
    They hold the same exact pin, or the action builds with one hatchling
    and everything else with another."""
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    group = pyproject["dependency-groups"]["build"]

    assert pyproject["build-system"]["requires"] == group
    assert all(re.fullmatch(r"[a-z0-9-]+==[0-9][0-9a-z.]*", requirement) for requirement in group)

    # The action installs from uv.lock, so a pin bumped without a re-lock
    # would change nothing there: the lock has to hold the same versions.
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {package["name"]: package["version"] for package in lock["package"]}
    (root,) = [package for package in lock["package"] if package["name"] == "sec-recon-agent"]
    in_lock = [
        f"{entry['name']}{entry['specifier']}"
        for entry in root["metadata"]["requires-dev"]["build"]
    ]

    assert in_lock == group
    assert [f"{name}=={locked[name]}" for name in (r.split("==")[0] for r in group)] == group


def test_setup_uv_is_given_an_exact_version() -> None:
    """Without a version the setup action takes `required-version` from the
    files in its working directory. Any exact version closes that; a range
    or a missing input does not. The value is bumped by hand."""
    assert re.fullmatch(r"\d+\.\d+\.\d+", _setup_uv_step()["with"]["version"])


def test_install_script_names_every_path_in_full(tmp_path: Path) -> None:
    """The step runs in the action's directory. Its script has to work from
    any directory: every path it hands uv comes from RUNNER_TEMP or the
    action path."""
    runner_temp = tmp_path / "runner-temp"
    action_path = tmp_path / "action"
    elsewhere = tmp_path / "elsewhere"
    fake_uv = tmp_path / "bin" / "uv"
    for directory in (runner_temp, action_path, elsewhere, fake_uv.parent):
        directory.mkdir()
    fake_uv.write_text('#!/bin/bash\nprintf "%s\\n" "$@" >> "$RUNNER_TEMP/uv-args"\n')
    fake_uv.chmod(0o755)

    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", _install_step()["run"]],
        cwd=elsewhere,
        env={
            "PATH": f"{fake_uv.parent}{os.pathsep}{os.environ['PATH']}",
            "RUNNER_TEMP": str(runner_temp),
            "ACTION_PATH": str(action_path),
            "PYTHON_VERSION": "3.13",
        },
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    paths = [arg for arg in (runner_temp / "uv-args").read_text().splitlines() if "/" in arg]
    assert paths
    assert all(path.startswith((str(runner_temp), str(action_path))) for path in paths)
    assert list(elsewhere.iterdir()) == []


def _run_step(
    runner_temp: Path,
    gate_stub: str,
    *,
    sbom_path: str = "sbom.json",
    strict: str = "false",
    env: dict[str, str] | None = None,
) -> StepRun:
    """Run the step with `gate_stub` standing in for the venv's interpreter."""
    stub = runner_temp / "sec-recon-gate-venv" / "bin" / "python"
    stub.parent.mkdir(parents=True, exist_ok=True)
    stub.write_text("#!/bin/bash\n" + gate_stub)
    stub.chmod(0o755)
    outputs_file = runner_temp / "github_output"
    outputs_file.unlink(missing_ok=True)
    args_file = runner_temp / "gate-args"
    args_file.unlink(missing_ok=True)
    chroma_file = runner_temp / "gate-chroma-dir"
    chroma_file.unlink(missing_ok=True)
    # GitHub runs `shell: bash` steps with these flags.
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", _gate_step_script()],
        env={
            "PATH": os.environ["PATH"],
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_OUTPUT": str(outputs_file),
            "GITHUB_TOKEN": "",
            "SBOM_PATH": sbom_path,
            "FAIL_ON": "act",
            "STRICT": strict,
            "ARTIFACT_URI": "",
            **(env or {}),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    written = outputs_file.read_text() if outputs_file.exists() else ""
    outputs = dict(line.split("=", 1) for line in written.splitlines())
    gate_args = args_file.read_text().splitlines() if args_file.exists() else None
    chroma_dir = Path(chroma_file.read_text()) if chroma_file.exists() else None
    return StepRun(proc.returncode, outputs, proc.stderr, gate_args, chroma_dir)


def test_each_invocation_gets_a_cache_directory_of_its_own(tmp_path: Path) -> None:
    # The gate takes a cache file as fresh on its mtime. Under a fixed name
    # it would read whatever sat there: a file the scanned repository
    # committed, when the directory is in the checkout (the first run has the
    # calling step ask for exactly that), or anything already in RUNNER_TEMP.
    first = _run_step(
        tmp_path, _WRITES_REPORT + "exit 0\n", env={"CHROMA_PERSIST_DIR": "data/cve_index"}
    )
    second = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n")

    for run in (first, second):
        assert run.chroma_dir is not None
        assert run.chroma_dir.name == "cve_index"
        created = run.chroma_dir.parent
        assert created.parent == tmp_path
        assert created.name.startswith("sec-recon-gate-cache.")
        assert stat.S_IMODE(created.stat().st_mode) == 0o700
        assert list(created.iterdir()) == []
    assert first.chroma_dir != second.chroma_dir
    assert "CHROMA_PERSIST_DIR" not in _gate_step()["env"]


def test_gate_does_not_start_without_its_cache_directory(tmp_path: Path) -> None:
    failing = tmp_path / "bin" / "mktemp"
    failing.parent.mkdir()
    failing.write_text("#!/bin/bash\nexit 1\n")
    failing.chmod(0o755)

    run = _run_step(
        tmp_path,
        _WRITES_REPORT + "exit 0\n",
        env={"PATH": f"{failing.parent}{os.pathsep}{os.environ['PATH']}"},
    )

    assert run.code == 2
    assert run.gate_args is None
    assert run.stderr.count("\n") == 1
    assert run.outputs["exit-code"] == "2"
    assert run.outputs["verdict"] == "fail"


def test_gate_is_started_in_isolated_mode(tmp_path: Path) -> None:
    # The venv's interpreter with -I: it ignores PYTHONPATH and keeps the
    # current directory, the scanned checkout, off sys.path. What -I does to
    # a planted sitecustomize.py is run for real in test_workspace_isolation.
    run = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n")

    assert run.gate_args is not None
    assert run.gate_args[:3] == ["-I", "-m", "sec_recon_agent.gate.cli"]


@pytest.mark.parametrize(
    ("gate_stub", "step_code", "exit_code", "verdict"),
    [
        (_WRITES_REPORT + "exit 0\n", 0, "0", "pass"),
        # A policy failure: the step itself succeeds so the SARIF still
        # uploads, and the last step enforces the code.
        (_WRITES_REPORT + "exit 1\n", 0, "1", "fail"),
        ("exit 2\n", 2, "2", "fail"),
    ],
)
def test_gate_exit_code_is_passed_through(
    tmp_path: Path, gate_stub: str, step_code: int, exit_code: str, verdict: str
) -> None:
    run = _run_step(tmp_path, gate_stub)

    assert run.code == step_code
    assert run.outputs["exit-code"] == exit_code
    assert run.outputs["verdict"] == verdict


def test_exit_one_without_a_report_is_reported_as_two(tmp_path: Path) -> None:
    # The interpreter died before the gate judged anything (a failed import
    # ahead of main(), say). That is "could not run", not a verdict.
    run = _run_step(tmp_path, _CRASH)

    assert run.code == 2
    assert run.outputs["exit-code"] == "2"


def test_exit_zero_without_a_report_is_not_a_pass(tmp_path: Path) -> None:
    # A pass always writes the report. An exit 0 with none is the CLI doing
    # something other than gating (printing --help, say).
    run = _run_step(tmp_path, "exit 0\n")

    assert run.code == 2
    assert run.outputs["exit-code"] == "2"
    assert run.outputs["verdict"] == "fail"


@pytest.mark.parametrize("killed_with", [137, 143, 127, 3])
def test_any_other_exit_code_is_reported_as_two(tmp_path: Path, killed_with: int) -> None:
    # OOM kill, SIGTERM, missing binary: the published contract is 0 / 1 / 2,
    # and none of these is a verdict, report file or not.
    run = _run_step(tmp_path, _WRITES_REPORT + f"exit {killed_with}\n")

    assert run.code == 2
    assert run.outputs["exit-code"] == "2"
    assert run.outputs["verdict"] == "fail"


def test_report_left_by_an_earlier_run_does_not_vouch_for_a_crash(tmp_path: Path) -> None:
    # The action used twice in one job shares RUNNER_TEMP.
    first = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n")
    second = _run_step(tmp_path, _CRASH)

    assert first.code == 0
    assert second.code == 2
    assert second.outputs["exit-code"] == "2"


@pytest.mark.parametrize("sbom_path", ["--help", "-h", "--strict", "sbom.json"])
def test_sbom_path_is_always_read_as_a_path(tmp_path: Path, sbom_path: str) -> None:
    # `sbom-path: --help` must not make the CLI print its help and exit 0.
    run = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n", sbom_path=sbom_path)

    assert run.gate_args is not None
    assert run.gate_args[-2:] == ["--", sbom_path]
    assert sbom_path not in run.gate_args[:-2]


@pytest.mark.parametrize(
    ("strict", "passed"),
    [
        ("true", True),
        ("True", True),
        ("TRUE", True),
        ("false", False),
        ("False", False),
    ],
)
def test_strict_is_read_case_insensitively(tmp_path: Path, strict: str, passed: bool) -> None:
    # YAML `strict: True` reaches the step as the string "True". Read as
    # "not true", it would silently run a strict job without --strict.
    run = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n", strict=strict)

    assert run.code == 0
    assert run.gate_args is not None
    assert ("--strict" in run.gate_args) is passed


@pytest.mark.parametrize("strict", ["yes", "1", "on", "", "truee"])
def test_strict_that_is_neither_true_nor_false_stops_the_step(tmp_path: Path, strict: str) -> None:
    run = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n", strict=strict)

    assert run.code == 2
    assert run.gate_args is None  # the gate never ran under a guessed setting
    assert run.stderr.count("\n") == 1
    assert "strict" in run.stderr
    assert run.outputs["exit-code"] == "2"
    assert run.outputs["verdict"] == "fail"
