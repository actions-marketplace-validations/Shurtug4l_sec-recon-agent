"""AsyncLazyCache: the lazy-singleton helper behind the Exploit-DB index and
the KEV catalog."""

import asyncio

import pytest

from sec_recon_agent.mcp_server.lazy_cache import AsyncLazyCache


async def test_concurrent_first_callers_build_once() -> None:
    builds = 0
    release = asyncio.Event()

    async def build() -> dict[str, int]:
        nonlocal builds
        builds += 1
        await release.wait()
        return {"built": builds}

    cache = AsyncLazyCache(build)
    callers = [asyncio.create_task(cache.get()) for _ in range(5)]
    await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(*callers)

    assert builds == 1
    assert all(result is results[0] for result in results)
    assert await cache.get() is results[0]


async def test_an_empty_value_is_a_value() -> None:
    """A feed with no entries yields an empty index: built once, not again."""
    builds = 0

    async def build() -> dict[str, int]:
        nonlocal builds
        builds += 1
        return {}

    cache = AsyncLazyCache(build)
    assert await cache.get() == {}
    assert await cache.get() == {}
    assert builds == 1


async def test_a_failed_build_stores_nothing_and_the_next_call_retries() -> None:
    attempts = 0

    async def build() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise OSError("feed down")
        return "index"

    cache = AsyncLazyCache(build)
    with pytest.raises(OSError, match="feed down"):
        await cache.get()
    assert await cache.get() == "index"
    assert attempts == 2


async def test_a_failed_build_does_not_fail_the_callers_waiting_behind_it() -> None:
    attempts = 0
    release = asyncio.Event()

    async def build() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            await release.wait()
            raise OSError("feed down")
        return "index"

    cache = AsyncLazyCache(build)
    first = asyncio.create_task(cache.get())
    second = asyncio.create_task(cache.get())
    await asyncio.sleep(0)
    release.set()
    outcomes = await asyncio.gather(first, second, return_exceptions=True)

    assert isinstance(outcomes[0], OSError)
    assert outcomes[1] == "index"


async def test_reset_drops_the_value() -> None:
    builds = 0

    async def build() -> int:
        nonlocal builds
        builds += 1
        return builds

    cache = AsyncLazyCache(build)
    assert await cache.get() == 1
    cache.reset()
    assert await cache.get() == 2
