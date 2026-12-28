"""sec-recon-gate CLI shell: exit codes and output plumbing.

run_gate is stubbed - the orchestration logic is covered in test_runner.py;
these tests pin the CI-facing contract (0 pass / 1 policy fail / 2 infra).
"""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import sec_recon_agent.gate.runner as runner_mod
from sec_recon_agent.agent.schema import SsvcAssessment, SsvcBasis, SsvcDecision
from sec_recon_agent.gate.cli import main
from sec_recon_agent.gate.models import GatePolicy, GateReport
from sec_recon_agent.mcp_server.errors import KevDownloadError, OsvServerError, SbomError


def make_report(*, passed: bool) -> GateReport:
    return GateReport(
        sbom_format="requirements",
        components_total=1,
        components_scanned=1,
        findings=[],
        ssvc=SsvcAssessment(
            decision=SsvcDecision.TRACK,
            rule="no-cves",
            rationale="test",
            driving_cve=None,
            basis=SsvcBasis.EVIDENCE,
        ),
        policy=GatePolicy(fail_on="act", triggered=[], passed=passed),
        tool_version="0.1.0",
    )


@pytest.fixture
def sbom_file(tmp_path: Path) -> Path:
    path = tmp_path / "requirements.txt"
    path.write_text("liba==1.0\n")
    return path


def stub_run_gate(monkeypatch: pytest.MonkeyPatch, outcome: GateReport | Exception) -> None:
    async def fake(content: str, **kwargs: Any) -> GateReport:
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(runner_mod, "run_gate", fake)


class TestExitCodes:
    def test_pass_is_zero(self, monkeypatch: pytest.MonkeyPatch, sbom_file: Path) -> None:
        stub_run_gate(monkeypatch, make_report(passed=True))
        assert main([str(sbom_file)]) == 0

    def test_policy_fail_is_one(self, monkeypatch: pytest.MonkeyPatch, sbom_file: Path) -> None:
        stub_run_gate(monkeypatch, make_report(passed=False))
        assert main([str(sbom_file)]) == 1

    def test_unreadable_input_is_two(self, tmp_path: Path) -> None:
        assert main([str(tmp_path / "missing.txt")]) == 2

    def test_path_after_double_dash_is_never_read_as_an_option(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The action passes `-- "$SBOM_PATH"`: a path spelled like an option
        # is a file that does not exist, not a request for help (exit 0).
        assert main(["--", "--help"]) == 2
        assert capsys.readouterr().err.startswith("unreadable SBOM:")

    def test_unusable_sbom_is_two(self, monkeypatch: pytest.MonkeyPatch, sbom_file: Path) -> None:
        stub_run_gate(monkeypatch, SbomError("nope"))
        assert main([str(sbom_file)]) == 2

    def test_kev_unavailable_is_two(self, monkeypatch: pytest.MonkeyPatch, sbom_file: Path) -> None:
        stub_run_gate(monkeypatch, KevDownloadError("catalog unreachable"))
        assert main([str(sbom_file)]) == 2

    def test_osv_unavailable_is_two(
        self,
        monkeypatch: pytest.MonkeyPatch,
        sbom_file: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        stub_run_gate(monkeypatch, OsvServerError("OSV returned HTTP 503"))
        assert main([str(sbom_file)]) == 2
        err = capsys.readouterr().err
        assert err == "OSV unreachable, refusing to gate blind: OSV returned HTTP 503\n"

    def test_osv_refusing_every_lookup_is_two_and_names_the_cause(
        self,
        monkeypatch: pytest.MonkeyPatch,
        sbom_file: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Not "unusable SBOM" (the SBOM is fine) and not "OSV unreachable"
        # (it answered): the line is the error's own, cause first.
        line = (
            "OSV refused every lookup (last: OSV returned HTTP 403); nothing could be scanned; "
            "components: 1 (osv_error=1), rejected entries: 0, non-package nodes: 0"
        )
        stub_run_gate(monkeypatch, runner_mod.OsvRefusedEveryLookupError(line))

        assert main([str(sbom_file)]) == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == line + "\n"

    @pytest.mark.parametrize(
        "exc",
        [
            RuntimeError("boom"),
            ValueError("first line\nsecond line\n  third line"),
            KeyError("missing"),
        ],
    )
    def test_unexpected_exception_is_two_on_one_line(
        self,
        monkeypatch: pytest.MonkeyPatch,
        sbom_file: Path,
        capsys: pytest.CaptureFixture[str],
        exc: Exception,
    ) -> None:
        # Exit 1 is the published code for a policy failure: a crash must
        # never be read as "the dependency tree is bad".
        stub_run_gate(monkeypatch, exc)

        assert main([str(sbom_file)]) == 2

        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.count("\n") == 1
        assert captured.err.startswith(f"gate could not run: {type(exc).__name__}")
        assert "Traceback" not in captured.err

    def test_undecodable_sbom_is_two(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        path = tmp_path / "sbom.json"
        path.write_bytes(b"\xff\xfe\x00not utf-8")

        assert main([str(path)]) == 2
        err = capsys.readouterr().err
        assert err.count("\n") == 1
        assert err.startswith("unreadable SBOM:")

    def test_failed_import_is_two_not_a_policy_failure(self, sbom_file: Path) -> None:
        # The break that once shipped: a dependency major removed a module
        # the tool chain imports. The console script must still reach main()
        # and its catch-all, or the traceback exits 1 and reads as a verdict.
        script = (
            "import sys\n"
            "sys.modules['mcp'] = None\n"
            "from sec_recon_agent.gate.cli import main\n"
            "raise SystemExit(main([sys.argv[1]]))\n"
        )

        proc = subprocess.run(
            [sys.executable, "-c", script, str(sbom_file)],
            capture_output=True,
            text=True,
            check=False,
        )

        assert proc.returncode == 2
        assert proc.stderr.count("\n") == 1
        assert proc.stderr.startswith("gate could not run: ")
        assert "mcp" in proc.stderr
        assert "Traceback" not in proc.stderr

    def test_unwritable_output_is_two(
        self,
        monkeypatch: pytest.MonkeyPatch,
        sbom_file: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        stub_run_gate(monkeypatch, make_report(passed=True))

        code = main([str(sbom_file), "--report", str(tmp_path / "missing-dir" / "gate.json")])

        assert code == 2
        assert capsys.readouterr().err.count("\n") == 1


class TestOutputs:
    def test_report_sarif_written_openvex_skipped_without_products(
        self,
        monkeypatch: pytest.MonkeyPatch,
        sbom_file: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        stub_run_gate(monkeypatch, make_report(passed=True))
        report_path = tmp_path / "gate.json"
        sarif_path = tmp_path / "gate.sarif"
        vex_path = tmp_path / "gate.vex.json"

        code = main(
            [
                str(sbom_file),
                "--report",
                str(report_path),
                "--sarif",
                str(sarif_path),
                "--openvex",
                str(vex_path),
            ]
        )

        assert code == 0
        parsed = json.loads(report_path.read_text())
        assert parsed["policy"]["passed"] is True
        sarif = json.loads(sarif_path.read_text())
        assert sarif["version"] == "2.1.0"
        assert sarif["runs"][0]["properties"]["source"] == "sec-recon-gate"
        # No findings -> no product identity -> the VEX is skipped, not fabricated.
        assert not vex_path.exists()
        err = capsys.readouterr().err
        assert "openvex skipped" in err
        assert "gate PASS" in err

    def test_fail_on_flag_maps_hyphen_to_literal(
        self, monkeypatch: pytest.MonkeyPatch, sbom_file: Path
    ) -> None:
        captured: dict[str, Any] = {}

        async def fake(content: str, **kwargs: Any) -> GateReport:
            captured.update(kwargs)
            return make_report(passed=True)

        monkeypatch.setattr(runner_mod, "run_gate", fake)
        assert main([str(sbom_file), "--fail-on", "track-star", "--strict"]) == 0
        assert captured["fail_on"] == "track_star"
        assert captured["strict"] is True
