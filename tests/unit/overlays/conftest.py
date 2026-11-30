from __future__ import annotations

import contextlib
import os
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from schemaguru.model.refs import ObjectRef
from schemaguru.model.structure import Column, Table
from schemaguru.store.sqlite import SQLiteStore

FIXTURES = Path(__file__).resolve().parent.parent.parent / "fixtures"

SHOP: dict[str, list[str]] = {
    "orders": ["order_id", "customer_id", "status", "created_at", "amount"],
    "customers": ["customer_id", "email"],
    "payments": ["payment_id", "order_id"],
    "events": ["event_id", "session_id"],
    "sessions": ["session_id"],
    "orders_backup_2019": ["order_id"],
}


@pytest.fixture
def store(tmp_path: Path) -> Iterator[SQLiteStore]:
    s = SQLiteStore(tmp_path / "t.db")
    for t, cols in SHOP.items():
        ref = ObjectRef(None, "shop", t)
        s.upsert_tables([Table(ref, "table")])
        s.upsert_columns(
            ref,
            [
                Column(ObjectRef(None, "shop", t, c), i, "STRING", "STRING", True, None, None)
                for i, c in enumerate(cols, 1)
            ],
        )
    yield s
    s.close()


posix_only = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX only")


def bounded(fn: Callable[[], object], fifo: Path, seconds: float = 2.0) -> object:
    """Run ``fn`` in a daemon thread; fail (never hang the suite) if it has not returned."""
    out: list[object] = []
    th = threading.Thread(target=lambda: out.append(fn()), daemon=True)
    t = time.perf_counter()
    th.start()
    th.join(seconds)
    if th.is_alive():
        with contextlib.suppress(OSError):  # a writer that closes at once: the reader sees EOF
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        pytest.fail(f"blocked for more than {seconds} s on a non-regular file")
    assert time.perf_counter() - t < seconds
    return out[0]


def stale_fstat(path: Path) -> Callable[[int], os.stat_result]:
    """An ``os.fstat`` that reports ``path`` (by inode) as empty: the file grew after the check."""
    real, ino = os.fstat, os.stat(path).st_ino

    def fstat(fd: int) -> os.stat_result:
        st = real(fd)
        return st if st.st_ino != ino else os.stat_result((*st[:6], 0, *st[7:10]))

    return fstat
