"""Contract tests for the shared NVD client. The NVD API is mocked via respx."""

import httpx
import pytest
import respx
from _pytest.monkeypatch import MonkeyPatch
from httpx import Response

from sec_recon_agent.config import Settings, settings
from sec_recon_agent.mcp_server import nvd_client
from sec_recon_agent.mcp_server.nvd_client import NVD_BASE_URL, NvdRateLimiter, nvd_get


@pytest.fixture(autouse=True)
def own_rate_limit_budget(monkeypatch: MonkeyPatch) -> None:
    # The module limiter is shared by the whole process: a request made here
    # would eat into the 30 s window the NVD tool suites wait on.
    monkeypatch.setattr(nvd_client, "nvd_limiter", NvdRateLimiter(max_requests=5))


async def _headers_sent_with(monkeypatch: MonkeyPatch, nvd_api_key: str) -> httpx.Headers:
    """Headers of one NVD request made with NVD_API_KEY loaded from the environment."""
    monkeypatch.setenv("NVD_API_KEY", nvd_api_key)
    monkeypatch.setattr(settings, "nvd_api_key", Settings(_env_file=None).nvd_api_key)
    route = respx.get(NVD_BASE_URL).mock(return_value=Response(200, json={"vulnerabilities": []}))
    async with httpx.AsyncClient() as client:
        await nvd_get(client, {"cveId": "CVE-2021-41773"})
    return route.calls.last.request.headers


@pytest.mark.parametrize("blank", ["", "   "])
@respx.mock
async def test_blank_api_key_sends_no_api_key_header(monkeypatch: MonkeyPatch, blank: str) -> None:
    """compose forwards an unset NVD_API_KEY as "". The keyless request carries
    no apiKey header at all, never an empty one."""
    headers = await _headers_sent_with(monkeypatch, blank)

    assert "apiKey" not in headers


@respx.mock
async def test_api_key_is_sent_when_set(monkeypatch: MonkeyPatch) -> None:
    headers = await _headers_sent_with(monkeypatch, "nvd-key")

    assert headers["apiKey"] == "nvd-key"
