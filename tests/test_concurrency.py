"""Concurrency accounting: short tunnels, multi-minute spans, gaps, restart."""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from app.concurrency import (
    MINUTE_SECONDS,
    MinutePeakTracker,
    build_concurrency_report,
    compute_peak,
    minute_index,
)
from app.storage import Storage

from conftest import connect_raw, make_harness, read_head, teardown_harness

# A clock far from the epoch so flooring bugs cannot hide behind round numbers.
BASE = 1_700_000_040.0  # exactly on a UTC minute boundary
M0 = int(BASE)


class FakeClock:
    def __init__(self, now: float = BASE):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def make_storage(tmp_path, name: str = "peaks.db") -> Storage:
    storage = Storage(str(tmp_path / name))
    await storage.open()
    return storage


async def drain(tracker: MinutePeakTracker, clock: FakeClock, seconds: float) -> list[dict]:
    """Advance the fake clock and finalise every minute that has ended."""

    clock.advance(seconds)
    return await tracker.finalize_due()


# -- pure aggregation ------------------------------------------------------


def test_peak_is_based_on_actual_intervals_not_sample_points():
    # Three overlapping intervals, none of them aligned to a tick.
    intervals = [(0.2, 0.9), (0.3, 0.8), (0.7, 1.5)]
    assert compute_peak(intervals) == 3
    assert compute_peak([(0.0, 0.1), (0.1, 0.2)]) == 1  # half-open, no overlap
    assert compute_peak([]) == 0


def test_fast_tunnel_still_counts():
    # Start == end (opened and closed between two observations).
    assert compute_peak([(5.0, 5.0)]) == 1


def test_minute_index_is_utc_minute():
    assert minute_index(0) == 0
    assert minute_index(59.999) == 0
    assert minute_index(60) == 1
    assert minute_index(BASE) == int(BASE // 60)


# -- tracker ---------------------------------------------------------------


async def test_minute_with_no_tunnels_is_saved_as_zero(tmp_path):
    storage = await make_storage(tmp_path)
    clock = FakeClock()
    tracker = MinutePeakTracker(storage, clock=clock)
    tracker.start_sync()
    try:
        results = await drain(tracker, clock, 2 * MINUTE_SECONDS)
        assert [item["peak"] for item in results] == [0, 0]
        assert all(item["saved"] for item in results)
        saved = await storage.get_minute_peaks(M0, M0 + 2 * MINUTE_SECONDS)
        assert saved == {M0: 0, M0 + MINUTE_SECONDS: 0}
    finally:
        await tracker.stop()
        await storage.close()


async def test_short_tunnel_is_counted_in_the_minute_it_happened(tmp_path):
    storage = await make_storage(tmp_path)
    clock = FakeClock(BASE)  # start exactly on a minute: M0 is fully observed
    tracker = MinutePeakTracker(storage, clock=clock)
    tracker.start_sync()
    try:
        clock.advance(3)
        tracker.tunnel_started(1)
        clock.advance(0.02)  # the whole tunnel lives between two sweeps
        tracker.tunnel_ended(1)
        clock.advance(2 * MINUTE_SECONDS)
        results = await tracker.finalize_due()
        assert [
            (item["minute_start"], item["peak"], item["complete"], item["saved"])
            for item in results
        ] == [
            (M0, 1, True, True),
            (M0 + MINUTE_SECONDS, 0, True, True),
        ]
        assert await storage.get_minute_peaks(M0, M0 + 2 * MINUTE_SECONDS) == {
            M0: 1,
            M0 + MINUTE_SECONDS: 0,
        }
    finally:
        await tracker.stop()
        await storage.close()


async def test_tunnel_spanning_minutes_counts_in_every_minute(tmp_path):
    storage = await make_storage(tmp_path)
    clock = FakeClock(BASE)
    tracker = MinutePeakTracker(storage, clock=clock)
    tracker.start_sync()
    try:
        clock.advance(10)
        tracker.tunnel_started(1)
        clock.advance(2 * MINUTE_SECONDS - 10)  # crosses M0 and M1
        results = await tracker.finalize_due()
        assert [(item["minute_start"], item["peak"]) for item in results] == [
            (M0, 1),
            (M0 + MINUTE_SECONDS, 1),
        ]

        clock.advance(MINUTE_SECONDS)  # now inside M3
        results = await tracker.finalize_due()
        assert [(item["minute_start"], item["peak"]) for item in results] == [
            (M0 + 2 * MINUTE_SECONDS, 1)
        ]

        clock.advance(10)  # ends 10 s into M3
        tracker.tunnel_ended(1)
        clock.advance(MINUTE_SECONDS)  # now inside M4
        results = await tracker.finalize_due()
        # M3 still held the tunnel for its first 10 seconds.
        assert [(item["minute_start"], item["peak"]) for item in results] == [
            (M0 + 3 * MINUTE_SECONDS, 1)
        ]

        clock.advance(MINUTE_SECONDS)
        results = await tracker.finalize_due()
        assert [(item["minute_start"], item["peak"], item["saved"]) for item in results] == [
            (M0 + 4 * MINUTE_SECONDS, 0, True)
        ]
    finally:
        await tracker.stop()
        await storage.close()


async def test_peak_uses_maximum_simultaneous_not_total(tmp_path):
    storage = await make_storage(tmp_path)
    clock = FakeClock(BASE)
    tracker = MinutePeakTracker(storage, clock=clock)
    tracker.start_sync()
    try:
        tracker.tunnel_started(1)
        clock.advance(5)
        tracker.tunnel_started(2)
        clock.advance(5)
        tracker.tunnel_started(3)
        clock.advance(5)
        tracker.tunnel_ended(1)
        tracker.tunnel_ended(2)
        tracker.tunnel_ended(3)
        # Ten more short tunnels, strictly sequential.
        for tunnel_id in range(10, 20):
            tracker.tunnel_started(tunnel_id)
            clock.advance(1)
            tracker.tunnel_ended(tunnel_id)
        clock.advance(MINUTE_SECONDS)
        results = await tracker.finalize_due()
        assert results[0]["peak"] == 3
    finally:
        await tracker.stop()
        await storage.close()


async def test_partial_start_minute_is_missing_after_restart(tmp_path):
    """The minute the process starts in is never saved; later ones are."""

    storage = await make_storage(tmp_path)
    clock = FakeClock(BASE + 30)  # mid-minute start
    tracker = MinutePeakTracker(storage, clock=clock)
    tracker.start_sync()
    try:
        tracker.tunnel_started(1)
        clock.advance(1)
        tracker.tunnel_ended(1)
        clock.advance(90)  # now 2:01 into the next minute
        results = await tracker.finalize_due()
        # M0 was only half observed; M1 was observed from its start.
        assert [(item["minute_start"], item["complete"], item["saved"]) for item in results] == [
            (M0, False, False),
            (M0 + MINUTE_SECONDS, True, True),
        ]
        assert await storage.get_minute_peaks(M0, M0 + 2 * MINUTE_SECONDS) == {
            M0 + MINUTE_SECONDS: 0
        }
    finally:
        await tracker.stop()
        await storage.close()


async def test_restart_keeps_saved_peaks_and_marks_new_gap(tmp_path):
    storage = await make_storage(tmp_path)
    clock = FakeClock(BASE)
    first = MinutePeakTracker(storage, clock=clock)
    first.start_sync()
    try:
        first.tunnel_started(1)
        await drain(first, clock, 2 * MINUTE_SECONDS)
    finally:
        await first.stop()
    await storage.close()

    # A new process starts 40 s into minute M3.
    restarted = await make_storage(tmp_path)
    clock2 = FakeClock(BASE + 3 * MINUTE_SECONDS + 40)
    second = MinutePeakTracker(restarted, clock=clock2)
    second.start_sync()
    try:
        clock2.advance(2 * MINUTE_SECONDS)
        await second.finalize_due()
        report = await build_concurrency_report(restarted, now=clock2.now, hours=1)
        status = {item["minute_start"]: item["status"] for item in report["items"]}
        assert status[M0] == "ok"
        assert status[M0 + MINUTE_SECONDS] == "ok"
        # M2 was never observed: absent, not zero.
        assert status[M0 + 2 * MINUTE_SECONDS] == "missing"
        # M3 was partially observed at startup: also missing.
        assert status[M0 + 3 * MINUTE_SECONDS] == "missing"
        # M4 was fully observed by the new process, with no tunnels.
        assert status[M0 + 4 * MINUTE_SECONDS] == "ok"
    finally:
        await second.stop()
        await restarted.close()


async def test_unsaved_minute_reads_as_missing(tmp_path):
    storage = await make_storage(tmp_path)
    clock = FakeClock(BASE)
    tracker = MinutePeakTracker(storage, clock=clock)
    tracker.start_sync()
    try:
        results = await drain(tracker, clock, MINUTE_SECONDS)
        assert results[0]["saved"] is True
        # Simulate a minute whose write failed: delete the row and read again.
        async with storage._write_lock:
            await storage.writer.execute("DELETE FROM tunnel_minute_peaks")
        report = await build_concurrency_report(storage, now=clock.now, hours=1)
        assert all(item["status"] == "missing" for item in report["items"])
        assert all(item["peak"] is None for item in report["items"])
    finally:
        await tracker.stop()
        await storage.close()


async def test_unsaved_minute_reads_as_missing(tmp_path):
    storage = await make_storage(tmp_path)
    clock = FakeClock(BASE)
    tracker = MinutePeakTracker(storage, clock=clock)
    tracker.start_sync()
    try:
        results = await drain(tracker, clock, MINUTE_SECONDS)
        assert results[0]["saved"] is True
        # Simulate a minute whose write failed: delete the row and read again.
        async with storage._write_lock:
            await storage.writer.execute("DELETE FROM tunnel_minute_peaks")
        report = await build_concurrency_report(storage, now=clock.now, hours=1)
        assert all(item["status"] == "missing" for item in report["items"])
        assert all(item["peak"] is None for item in report["items"])
    finally:
        await tracker.stop()
        await storage.close()


async def test_report_window_has_one_entry_per_minute(tmp_path):
    storage = await make_storage(tmp_path)
    try:
        await storage.save_minute_peak(M0, 4)
        report = await build_concurrency_report(storage, now=BASE + 24 * 3600, hours=24)
        assert len(report["items"]) == 24 * 60
        assert report["items"][-1]["minute_start"] == M0 + 24 * 3600 - MINUTE_SECONDS
        listed = [item for item in report["items"] if item["status"] == "ok"]
        assert len(listed) == 1
        assert listed[0]["peak"] == 4
        assert report["summary"]["max_peak"] == 4
        assert report["summary"]["missing_minutes"] == 24 * 60 - 1
    finally:
        await storage.close()


# -- through the real proxy ------------------------------------------------


async def _echo_upstream():
    async def handle(reader, writer):
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def dial():
        return await asyncio.open_connection("127.0.0.1", port)

    return server, dial


async def test_proxy_counts_short_tunnel_and_transfers_normally(tmp_path):
    h = await make_harness(tmp_path)
    clock = FakeClock(BASE)
    tracker = MinutePeakTracker(h.storage, clock=clock)
    tracker.start_sync()
    h.proxy.concurrency = tracker
    server, dial = await _echo_upstream()
    h.dialer.add("10.0.0.5", dial)
    h.resolver.answer["demo.internal"] = ["10.0.0.5"]
    try:
        async with connect_raw(h, "demo.internal:8080") as (reader, writer):
            assert (await read_head(reader))[0] == 200
            writer.write(b"ping")
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(4), timeout=2) == b"ping"
            await asyncio.sleep(0.05)
            # The summary write must not depend on tunnel teardown: the
            # tunnel is still open and forwarding.
            writer.write(b"pong")
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(4), timeout=2) == b"pong"
        await asyncio.sleep(0.1)
        clock.advance(2 * MINUTE_SECONDS)
        results = await tracker.finalize_due()
        assert results and results[0]["peak"] == 1
    finally:
        await tracker.stop()
        server.close()
        await server.wait_closed()
        await teardown_harness(h)


async def test_summary_written_while_a_tunnel_keeps_forwarding(tmp_path):
    """Persistence runs concurrently with a live tunnel and does not pause it."""

    h = await make_harness(tmp_path)
    clock = FakeClock(BASE)
    tracker = MinutePeakTracker(h.storage, clock=clock)
    tracker.start_sync()
    h.proxy.concurrency = tracker
    server, dial = await _echo_upstream()
    h.dialer.add("10.0.0.5", dial)
    h.resolver.answer["demo.internal"] = ["10.0.0.5"]
    try:
        async with connect_raw(h, "demo.internal:8080") as (reader, writer):
            assert (await read_head(reader))[0] == 200
            clock.advance(MINUTE_SECONDS)
            results = await tracker.finalize_due()
            assert results[0]["peak"] == 1
            # Traffic still flows after the summary was written.
            for index in range(5):
                payload = f"tick-{index}".encode()
                writer.write(payload)
                await writer.drain()
                assert await asyncio.wait_for(
                    reader.readexactly(len(payload)), timeout=2
                ) == payload
            clock.advance(5)  # the tunnel ends 5 s into M1
        await asyncio.sleep(0.1)
        clock.advance(MINUTE_SECONDS)
        results = await tracker.finalize_due()
        by_minute = {item["minute_start"]: item["peak"] for item in results}
        assert by_minute[M0 + MINUTE_SECONDS] == 1
    finally:
        await tracker.stop()
        server.close()
        await server.wait_closed()
        await teardown_harness(h)


# -- CLI ------------------------------------------------------------------


def test_cli_reads_saved_peaks_and_marks_missing(tmp_path, capsys):
    # Sync test: the CLI owns its own asyncio.run(), which cannot nest in the
    # event loop pytest-asyncio creates for async tests.
    import asyncio
    import json

    from app import concurrency_report

    db = str(tmp_path / "cli.db")

    async def seed():
        storage = Storage(db)
        await storage.open()
        try:
            minute = (int(__import__("time").time()) // 60 - 12) * 60
            await storage.save_minute_peak(minute, 2)
            await storage.save_minute_peak(minute + 60, 0)
        finally:
            await storage.close()

    asyncio.run(seed())

    assert concurrency_report.main(["--db", db, "--hours", "1", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["recorded_minutes"] == 2
    assert report["summary"]["max_peak"] == 2

    assert concurrency_report.main(["--db", db, "--hours", "1", "--only-data"]) == 0
    out = capsys.readouterr().out
    assert "peak=2" in out
    assert "peak=0" in out
    assert "缺测（" not in out  # every printed data row has a saved peak


async def test_storage_table_is_created_on_an_existing_database(tmp_path):
    """Opening a database from the previous version adds the new table."""

    db = str(tmp_path / "legacy.db")
    old = Storage(db)
    await old.open()
    await old.close()
    # Simulate a database written before minute peaks existed.
    import aiosqlite

    conn = await aiosqlite.connect(db)
    try:
        await conn.execute("DROP TABLE tunnel_minute_peaks")
        await conn.commit()
    finally:
        await conn.close()

    storage = Storage(db)
    await storage.open()
    try:
        assert await storage.get_minute_peaks(M0, M0 + 60) == {}
        await storage.save_minute_peak(M0, 3)
        assert await storage.get_minute_peaks(M0, M0 + 60) == {M0: 3}
    finally:
        await storage.close()


async def test_web_panel_and_api_read_only_persisted_rows(tmp_path):
    """The endpoint does not invent a peak for the in-progress minute."""

    from app.concurrency import build_concurrency_report

    storage = await make_storage(tmp_path, "api.db")
    clock = FakeClock(BASE)
    tracker = MinutePeakTracker(storage, clock=clock)
    tracker.start_sync()
    try:
        tracker.tunnel_started(1)
        clock.advance(MINUTE_SECONDS + 5)
        report_before = await build_concurrency_report(storage, now=clock.now, hours=1)
        # The ticker has not run yet: nothing at all is persisted.
        assert report_before["summary"]["recorded_minutes"] == 0
        await tracker.finalize_due()
        report_after = await build_concurrency_report(storage, now=clock.now, hours=1)
        assert report_after["summary"]["recorded_minutes"] == 1
        last = report_after["items"][-1]
        assert last["minute_start"] == M0
        assert last["peak"] == 1
        # The in-progress minute is outside the window by construction.
        assert last["minute_start_utc"] == "2023-11-14T22:14:00Z"
    finally:
        await tracker.stop()
        await storage.close()


async def test_persistence_does_not_block_a_live_tunnel(tmp_path):
    """While a minute is being written, an open tunnel still forwards bytes."""

    class SlowStore:
        def __init__(self, inner):
            self.inner = inner
            self.entered = asyncio.Event()
            self.release = asyncio.Event()

        async def save_minute_peak(self, minute_start, peak):
            self.entered.set()
            await self.release.wait()  # hold the write open
            await self.inner.save_minute_peak(minute_start, peak)

        async def get_minute_peaks(self, start, end):
            return await self.inner.get_minute_peaks(start, end)

    h = await make_harness(tmp_path)
    clock = FakeClock(BASE)
    store = SlowStore(h.storage)
    tracker = MinutePeakTracker(store, clock=clock)
    tracker.start_sync()
    h.proxy.concurrency = tracker
    server, dial = await _echo_upstream()
    h.dialer.add("10.0.0.5", dial)
    h.resolver.answer["demo.internal"] = ["10.0.0.5"]
    try:
        async with connect_raw(h, "demo.internal:8080") as (reader, writer):
            assert (await read_head(reader))[0] == 200
            clock.advance(MINUTE_SECONDS)
            write_task = asyncio.create_task(tracker.finalize_due())
            await asyncio.wait_for(store.entered.wait(), timeout=2)
            assert not write_task.done()  # the write is stalled on purpose

            # The tunnel is not blocked by the stalled summary write.
            payload = b"during-write"
            writer.write(payload)
            await writer.drain()
            assert await asyncio.wait_for(
                reader.readexactly(len(payload)), timeout=2
            ) == payload

            # A brand-new tunnel can also be established and forward while the
            # summary write is still in flight.
            async with connect_raw(h, "demo.internal:8080") as (r2, w2):
                assert (await read_head(r2))[0] == 200
                w2.write(b"new-tunnel")
                await w2.drain()
                assert await asyncio.wait_for(
                    r2.readexactly(10), timeout=2
                ) == b"new-tunnel"

            store.release.set()
            results = await asyncio.wait_for(write_task, timeout=2)
            assert results[0]["peak"] == 1
    finally:
        await tracker.stop()
        server.close()
        await server.wait_closed()
        await teardown_harness(h)
