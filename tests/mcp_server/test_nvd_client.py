"""Cancellation contract of the shared NVD client and its rate limiter.

The limiter takes its slot before the request goes out, so a cancelled call
keeps the slot it took (NVD may already have counted the request) until the
window drops it. What must hold: the lock is free afterwards, the next caller
is served from the remaining budget, and a caller cancelled while still
waiting for a slot took none.
"""

import asyncio

import httpx
import respx
from _pytest.monkeypatch import MonkeyPatch

from sec_recon_agent.mcp_server import nvd_client
from sec_recon_agent.mcp_server.nvd_client import NVD_BASE_URL, NvdRateLimiter, nvd_get

PARAMS = {"cveId": "CVE-2021-41773"}
WINDOW_SECONDS = 30.0
# Waited out only when a test fails: a hang becomes a failure, and the bound
# stays far below the window a wrongly throttled call would sleep.
FAILURE_BOUND_SECONDS = 5.0


@respx.mock
async def test_cancelling_an_in_flight_request_costs_one_slot_and_serves_the_next_call(
    monkeypatch: MonkeyPatch,
) -> None:
    limiter = NvdRateLimiter(max_requests=2, window_seconds=WINDOW_SECONDS)
    monkeypatch.setattr(nvd_client, "nvd_limiter", limiter)
    in_flight = asyncio.Event()

    async def never_answers(request: httpx.Request) -> httpx.Response:
        in_flight.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    route = respx.get(url__startswith=NVD_BASE_URL).mock(side_effect=never_answers)

    async with httpx.AsyncClient() as client:
        task = asyncio.create_task(nvd_get(client, PARAMS))
        await asyncio.wait_for(in_flight.wait(), timeout=FAILURE_BOUND_SECONDS)
        task.cancel()
        # A cancellation turned into a retry would wait here forever.
        done, _ = await asyncio.wait({task}, timeout=FAILURE_BOUND_SECONDS)
        assert done and task.cancelled()

        assert len(limiter._timestamps) == 1

        route.mock(return_value=httpx.Response(200, json={"totalResults": 0}))
        # The next call is granted without waiting for the window.
        payload = await asyncio.wait_for(nvd_get(client, PARAMS), timeout=FAILURE_BOUND_SECONDS)

    assert payload == {"totalResults": 0}
    assert len(limiter._timestamps) == 2


@respx.mock
async def test_cancelling_a_call_that_waits_for_a_slot_takes_none(
    monkeypatch: MonkeyPatch,
) -> None:
    limiter = NvdRateLimiter(max_requests=1, window_seconds=WINDOW_SECONDS)
    monkeypatch.setattr(nvd_client, "nvd_limiter", limiter)
    route = respx.get(url__startswith=NVD_BASE_URL).mock(
        return_value=httpx.Response(200, json={"totalResults": 0})
    )

    async with httpx.AsyncClient() as client:
        await nvd_get(client, PARAMS)
        taken = list(limiter._timestamps)

        waiter = asyncio.create_task(nvd_get(client, PARAMS))
        done, _ = await asyncio.wait({waiter}, timeout=0.05)
        assert not done, "a full window must make the second call wait"
        waiter.cancel()
        # A limiter that swallowed the cancellation would sleep out the window.
        done, _ = await asyncio.wait({waiter}, timeout=FAILURE_BOUND_SECONDS)
        assert done and waiter.cancelled()

    assert not limiter._lock.locked()
    assert list(limiter._timestamps) == taken
    assert route.call_count == 1
