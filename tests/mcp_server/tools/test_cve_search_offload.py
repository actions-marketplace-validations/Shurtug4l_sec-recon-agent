"""cve_semantic_search keeps its blocking retrieval off the event loop.

Kept apart from test_cve_search.py, whose session fixture loads the ONNX
embedder: nothing here touches ChromaDB or the model.
"""

import threading
from pathlib import Path

import pytest
from _pytest.monkeypatch import MonkeyPatch

from sec_recon_agent.config import settings
from sec_recon_agent.mcp_server.tools import cve_search


@pytest.mark.parametrize(
    ("hybrid", "query_fn"),
    [(True, "_hybrid_query_sync"), (False, "_dense_query_sync")],
)
async def test_retrieval_runs_off_the_event_loop_thread(
    monkeypatch: MonkeyPatch, tmp_path: Path, hybrid: bool, query_fn: str
) -> None:
    """Embedding and the index query are synchronous and CPU-bound: on the
    loop thread they would stall every other call the server is handling."""
    ran_on: list[int] = []

    def fake_query(query: str, top_k: int) -> list[tuple[str, str, float]]:
        ran_on.append(threading.get_ident())
        return [("CVE-2026-5001", "a description", 0.5)]

    def real_index() -> None:
        pytest.fail("the real retrieval path ran: it would open ChromaDB and load the model")

    monkeypatch.setattr(cve_search, query_fn, fake_query)
    # If a refactor routes around the faked function, fail before the index
    # opens, and never under the real persist dir.
    monkeypatch.setattr(cve_search, "_get_collection", real_index)
    monkeypatch.setattr(settings, "chroma_persist_dir", tmp_path / "chroma")
    monkeypatch.setattr(settings, "retrieval_hybrid_enabled", hybrid)

    results = await cve_search.cve_semantic_search("anything")

    assert [r.cve_id for r in results] == ["CVE-2026-5001"]
    assert len(ran_on) == 1
    assert ran_on[0] != threading.get_ident()
