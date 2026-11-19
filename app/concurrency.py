"""Per-minute tunnel concurrency peaks.

The operator reserves egress capacity from *actual* concurrency: how many
tunnels were forwarding at the same instant. This module keeps that answer
exact with an interval sweep, not with periodic sampling:

* A tunnel contributes from the moment it actually starts forwarding (after
  the ``200 Connection Established`` handshake) until the moment its last
  direction stops. Very short tunnels are given a tiny non-zero duration, so
  a tunnel that opens and closes between two ticks still counts.
* A tunnel that is still forwarding when a minute ends is counted as present
  for that whole minute. A tunnel spanning several minutes therefore appears
  in every one of them, even if no new connection was made in those minutes.
* A minute is persisted only after it has fully ended and was covered by the
  collector for its entire span. A fully collected minute with no tunnels is
  persisted with peak ``0``.
* Minutes that were never fully collected (the minute in which the process
  started or stopped) or could not be persisted are simply absent from the
  table. Readers mark absent minutes in the requested window as missing
  (缺测); peaks that were saved before a restart stay readable.

Events are recorded with plain O(1) dictionary updates from the proxy data
path. Persistence happens once per minute in a background task; it never
pauses or enumerates live tunnels, so tunnels keep accepting and forwarding
while a summary is being written.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import time
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Protocol

logger = logging.getLogger("controlled_egress.concurrency")

MINUTE_SECONDS = 60
# A tunnel that lives for less than two clock ticks still occupied egress for
# an instant. Representing it as a tiny interval makes the sweep count it once
# without inventing a whole extra second of load.
MIN_TUNNEL_SECONDS = 1e-6


class MinutePeakStore(Protocol):
    async def save_minute_peak(self, minute_start: int, peak: int) -> None: ...

    async def get_minute_peaks(self, start: int, end: int) -> dict[int, int]: ...


def minute_index(epoch: float) -> int:
    """UTC minute index (epoch seconds / 60, floored)."""

    return int(math.floor(epoch / MINUTE_SECONDS))


def utc_iso(epoch: float | int) -> str:
    return (
        datetime.fromtimestamp(epoch, tz=timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def compute_peak(intervals: Iterable[tuple[float, float]]) -> int:
    """Exact maximum overlap of half-open ``[start, end)`` intervals."""

    events: list[tuple[float, int]] = []
    for start, end in intervals:
        if end < start:
            continue
        if end - start < MIN_TUNNEL_SECONDS:
            end = start + MIN_TUNNEL_SECONDS
        events.append((start, 1))
        events.append((end, -1))
    # Ends sort before starts at the same timestamp: [a, b) and [b, c) do not
    # overlap. The sweep records the active count *after* applying each event.
    events.sort(key=lambda item: (item[0], item[1]))
    active = 0
    peak = 0
    for _timestamp, delta in events:
        active += delta
        if active > peak:
            peak = active
    return peak


class MinutePeakTracker:
    """Tracks tunnel forwarding intervals and persists per-minute peaks."""

    def __init__(
        self,
        storage: MinutePeakStore,
        *,
        clock: Callable[[], float] = time.time,
        tick_interval: float = 1.0,
    ):
        self.storage = storage
        self.clock = clock
        self.tick_interval = tick_interval
        self._started_at: float | None = None
        self._first_complete_minute: int | None = None
        self._last_finalized: int | None = None
        self._active: dict[int, float] = {}
        self._pending: dict[int, list[tuple[float, float]]] = {}
        self._task: asyncio.Task | None = None
        self._stop_event: asyncio.Event | None = None
        self._stopping = False
        self._closed = False

    # -- lifecycle ---------------------------------------------------------

    def now(self) -> float:
        return self.clock()

    @property
    def started_at(self) -> float | None:
        return self._started_at

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    @property
    def last_finalized_minute_start(self) -> int | None:
        """Start of the newest UTC minute whose peak has been computed.

        ``None`` until a minute at or after the collection start was handled.
        """

        if self._last_finalized is None or self._started_at is None:
            return None
        if self._last_finalized < minute_index(self._started_at):
            return None
        return self._last_finalized * MINUTE_SECONDS

    def start_sync(self, now: float | None = None) -> None:
        """Mark the collection start without scheduling the background ticker.

        The minute containing the start instant is only partially observed and
        is never persisted. If the process happens to start exactly on a UTC
        minute boundary, that minute *is* fully covered and is persisted.
        """

        if self._started_at is not None:
            return
        started = self.now() if now is None else now
        self._started_at = started
        self._first_complete_minute = int(math.ceil(started / MINUTE_SECONDS))
        # Start one minute before the first complete one so the partially
        # observed start minute is still computed (and reported as incomplete)
        # instead of silently skipped.
        self._last_finalized = minute_index(started) - 1

    async def start(self, *, background: bool = True) -> None:
        self.start_sync()
        if not background or self._task is not None:
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._run(), name="minute-peak-ticker")

    async def _run(self) -> None:
        assert self._stop_event is not None
        while not self._stopping:
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.tick_interval)
            except asyncio.TimeoutError:
                pass
            if self._stopping:
                break
            try:
                await self.finalize_due()
            except asyncio.CancelledError:
                raise
            except Exception:  # pragma: no cover - a tick failure must not kill the loop
                logger.exception("failed to persist a minute concurrency peak")

    async def stop(self) -> None:
        """Stop the ticker and finalise every fully completed minute."""

        if self._closed:
            return
        self._stopping = True
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            task = self._task
            self._task = None
            try:
                # Let an in-flight tick finish its write instead of cancelling
                # it mid-statement; a minute already advanced in memory must
                # not be lost because shutdown raced with persistence.
                await asyncio.wait_for(asyncio.shield(task), timeout=self.tick_interval + 5)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                task.cancel()
            except Exception:  # pragma: no cover - ticker errors are logged already
                pass
            if not task.done():
                task.cancel()
            with contextlib.suppress(Exception, asyncio.CancelledError):
                await task
        if self._started_at is not None:
            try:
                await self.finalize_due()
            except Exception:  # pragma: no cover - shutdown should still close storage
                logger.exception("failed to flush minute concurrency peaks at shutdown")

    async def flush(self) -> list[dict[str, Any]]:
        """Finalise completed minutes that are ready to be saved."""

        return await self.finalize_due()

    def close(self) -> None:
        """Discard in-memory intervals once the proxy has stopped.

        The minute in progress when the process exits is only partially
        observed and must never be persisted.
        """

        self._closed = True
        self._stopping = True
        self._active.clear()
        self._pending.clear()

    # -- tunnel events -----------------------------------------------------

    def tunnel_started(self, tunnel_id: int, now: float | None = None) -> None:
        if self._started_at is None:
            self.start_sync(now)
        self._active[tunnel_id] = self.now() if now is None else now

    def tunnel_ended(self, tunnel_id: int, now: float | None = None) -> None:
        start = self._active.pop(tunnel_id, None)
        if start is None or self._last_finalized is None:
            return
        ended = self.now() if now is None else now
        if ended < start:  # monotonic clocks should not do this; be safe
            ended = start

        start_minute = minute_index(start)
        # end is exclusive. A tunnel ending exactly on a minute boundary
        # belongs to the minute before it.
        last_minute = max(start_minute, int(math.ceil(ended / MINUTE_SECONDS)) - 1)
        # Minutes at or before _last_finalized were already computed from the
        # live active set; only later minutes need the completed interval.
        first_open_minute = max(start_minute, self._last_finalized + 1)
        for minute in range(first_open_minute, last_minute + 1):
            minute_start = minute * MINUTE_SECONDS
            minute_end = minute_start + MINUTE_SECONDS
            clipped_start = max(start, minute_start)
            clipped_end = min(ended, minute_end)
            if clipped_end <= clipped_start:
                # The tunnel opened and closed inside this very instant (a
                # fast tunnel at a clock tick). It still occupied egress for
                # an instant, so give it a minimal non-zero interval in the
                # minute that contains its start.
                clipped_start = start
                clipped_end = min(start + MIN_TUNNEL_SECONDS, minute_end)
                if clipped_end <= clipped_start:
                    continue
            self._pending.setdefault(minute, []).append((clipped_start, clipped_end))

    def active_count(self) -> int:
        return len(self._active)

    # -- aggregation -------------------------------------------------------

    async def finalize_due(self, now: float | None = None) -> list[dict[str, Any]]:
        """Compute and persist every fully ended UTC minute not yet handled."""

        if self._started_at is None:
            self.start_sync(now)
            return []
        assert self._last_finalized is not None
        assert self._first_complete_minute is not None

        current_minute = minute_index(self.now() if now is None else now)
        out: list[dict[str, Any]] = []
        while self._last_finalized + 1 < current_minute:
            minute = self._last_finalized + 1
            minute_start = minute * MINUTE_SECONDS
            minute_end = minute_start + MINUTE_SECONDS

            intervals = self._pending.pop(minute, [])
            # Every tunnel still active now was forwarding continuously up to
            # this instant, so it was present for this whole completed minute
            # (clipped to its actual start).
            for start in self._active.values():
                if start < minute_end:
                    intervals.append((max(start, minute_start), minute_end))

            peak = compute_peak(intervals)
            complete = minute >= self._first_complete_minute
            # Advance before awaiting disk: tunnel events arriving during the
            # write belong to later minutes and must not be double counted.
            self._last_finalized = minute

            saved = False
            if complete:
                attempts = 2
                for attempt in range(attempts):
                    try:
                        await self.storage.save_minute_peak(minute_start, peak)
                        saved = True
                        break
                    except Exception:  # pragma: no cover - unsaved minutes read as missing
                        if attempt + 1 == attempts:
                            logger.exception(
                                "could not save minute concurrency peak for %s",
                                utc_iso(minute_start),
                            )
                        else:
                            await asyncio.sleep(0.05)
            out.append(
                {
                    "minute_start": minute_start,
                    "minute_start_utc": utc_iso(minute_start),
                    "peak": peak,
                    "saved": saved,
                    "complete": complete,
                }
            )
        return out


async def build_concurrency_report(
    storage: MinutePeakStore,
    *,
    now: float | None = None,
    hours: int = 24,
) -> dict[str, Any]:
    """Build the last ``hours`` completed UTC minutes from persisted peaks.

    Every minute in the window gets exactly one entry. A saved row (including
    ``peak = 0``) is reported as measured; a missing row is reported as
    ``status = "missing"`` with ``peak = null`` so restarts and unsaved
    minutes are visible rather than silently treated as zero.
    """

    if hours < 1:
        raise ValueError("hours must be at least 1")
    current = time.time() if now is None else now
    end_minute = minute_index(current)
    start_minute = end_minute - hours * 60
    saved = await storage.get_minute_peaks(
        start_minute * MINUTE_SECONDS, end_minute * MINUTE_SECONDS
    )

    items: list[dict[str, Any]] = []
    recorded = 0
    missing = 0
    nonzero = 0
    max_peak: int | None = None
    max_peak_minute: int | None = None
    for minute in range(start_minute, end_minute):
        minute_start = minute * MINUTE_SECONDS
        if minute_start in saved:
            peak = int(saved[minute_start])
            status = "ok"
            recorded += 1
            if peak > 0:
                nonzero += 1
            if max_peak is None or peak > max_peak:
                max_peak = peak
                max_peak_minute = minute_start
        else:
            peak = None
            status = "missing"
            missing += 1
        items.append(
            {
                "minute_start": minute_start,
                "minute_start_utc": utc_iso(minute_start),
                "peak": peak,
                "status": status,
            }
        )

    return {
        "ok": True,
        "now_utc": utc_iso(current),
        "window_start_utc": utc_iso(start_minute * MINUTE_SECONDS),
        "window_end_utc": utc_iso(end_minute * MINUTE_SECONDS),
        "minute_seconds": MINUTE_SECONDS,
        "items": items,
        "summary": {
            "minutes": hours * 60,
            "recorded_minutes": recorded,
            "missing_minutes": missing,
            "nonzero_minutes": nonzero,
            "max_peak": max_peak,
            "max_peak_minute_utc": utc_iso(max_peak_minute) if max_peak_minute is not None else None,
        },
    }
