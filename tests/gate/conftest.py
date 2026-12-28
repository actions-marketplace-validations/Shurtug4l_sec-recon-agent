import pytest
from mcp.server.fastmcp.server import Settings as FastMcpSettings

from sec_recon_agent import config


@pytest.fixture(autouse=True)
def gate_process_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """main() marks the process and clears the MCP SDK's dotenv file, for good:
    a gate process never needs them back. Run in-process by a test, both would
    outlive it, and every later test and child process would start as a gate.
    Registering the two keys here makes teardown put back what the test found.

    main() also refuses to run on settings loaded before it marked the process,
    which is every in-process call here: pytest imported them at collection.
    These tests stub the feeds or the runner and read no cache, so they stand
    in for a gate process. The refusal itself is tested in a real process."""
    monkeypatch.setenv(config.GATE_PROCESS_ENV, "0")
    sdk_config = FastMcpSettings.model_config
    monkeypatch.setitem(sdk_config, "env_file", sdk_config.get("env_file"))
    monkeypatch.setattr(config, "LOADED_AS_GATE", True)
