"""Process-wide lazy value for the feed-backed tools."""

import asyncio
from collections.abc import Awaitable, Callable


class AsyncLazyCache[T]:
    """A value built once per process, on first use, by an async builder.

    Double-checked locking: the fast path reads the stored value without the
    lock; two coroutines arriving at the first call build once, the second
    waits and reads what the first stored. A build that raises stores
    nothing, so the next call tries again.

    The lock is an `asyncio.Lock`, the one type for every cache built on the
    event loop: the builders await (a feed download, a thread hand-off), and
    a `threading.Lock` held across an await would stall every other tool
    call. The two caches that are built off the loop keep a `threading.Lock`
    and are not built on this class: the Chroma collection and its BM25 index
    (cve_search.py, opened inside `asyncio.to_thread` and by synchronous
    callers) and the bundled ATT&CK mapping (attack.py, a synchronous tool
    with no await to interleave on).
    """

    def __init__(self, build: Callable[[], Awaitable[T]]) -> None:
        self._build = build
        self._value: T | None = None
        self._lock = asyncio.Lock()

    async def get(self) -> T:
        if self._value is not None:
            return self._value
        async with self._lock:
            if self._value is None:
                self._value = await self._build()
            return self._value

    def reset(self) -> None:
        """Drop the stored value: the next `get` builds again."""
        self._value = None
