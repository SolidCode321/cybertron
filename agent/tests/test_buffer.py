import threading

from cybertron_agent.buffer import FlowBuffer


def _rec(i):
    return {"i": i}


def test_fifo_peek_delete(tmp_path):
    b = FlowBuffer(str(tmp_path / "b.db"))
    b.put_many([_rec(i) for i in range(10)])
    assert b.count() == 10
    batch = b.peek(4)
    assert [r["i"] for _, r in batch] == [0, 1, 2, 3]
    assert b.delete([rid for rid, _ in batch]) == 4
    assert [r["i"] for _, r in b.peek(100)] == list(range(4, 10))
    assert b.count() == 6


def test_trim_drops_oldest(tmp_path, caplog):
    b = FlowBuffer(str(tmp_path / "b.db"), max_rows=5)
    b.put_many([_rec(i) for i in range(8)])
    assert b.count() == 5
    assert [r["i"] for _, r in b.peek(10)] == [3, 4, 5, 6, 7]
    assert any("dropped 3 oldest" in m for m in caplog.messages)


def test_persistence(tmp_path):
    path = str(tmp_path / "b.db")
    b = FlowBuffer(path)
    b.put_many([_rec(i) for i in range(3)])
    b.close()
    b2 = FlowBuffer(path)
    assert b2.count() == 3
    assert [r["i"] for _, r in b2.peek(10)] == [0, 1, 2]


def test_wal_mode(tmp_path):
    b = FlowBuffer(str(tmp_path / "b.db"))
    mode = b._conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"


def test_thread_safety(tmp_path):
    b = FlowBuffer(str(tmp_path / "b.db"))

    def writer(base):
        for i in range(100):
            b.put(_rec(base + i))

    threads = [threading.Thread(target=writer, args=(k * 1000,)) for k in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert b.count() == 400
    assert len(b.peek(1000)) == 400
