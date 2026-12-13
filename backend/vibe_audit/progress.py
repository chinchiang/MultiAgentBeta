"""The progress feed: a run's stored events handed to a follower in sequence, and the moment the run will have no more.

A follower waits to be woken instead of polling: the store tells the feed once a commit wrote or removed a run, and the
engine once an attempt has ended. Only one controller process writes a data directory or database, so the writer and every
follower share this process and an in-process wake is the whole story; a read every heartbeat still catches a write that
told no one."""
from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator
from dataclasses import dataclass

from .store import RunNotFound

# The least time between two reads of one feed: a run saving many events at once is read twice a second at most.
READ_SPACING = .5
# The statuses a run can still add events in; a created run stays followed until it starts.
OPEN = {"running", "cancelling", "created"}


@dataclass(frozen=True)
class ProgressUpdate:
    """The stored events after the follower's cursor, in order (none when a heartbeat passed without any), and whether
    the run will have no more."""
    events: list
    ended: bool = False


class ProgressFeed:
    def __init__(self, store, engine):
        self.store = store
        self.engine = engine
        # Each follower's wake, by its event loop and run: one store serves more than one loop (tests, the worker host),
        # and a wake reaches a loop only through call_soon_threadsafe.
        self.waiting: dict[asyncio.AbstractEventLoop, dict[str, set[asyncio.Event]]] = {}
        self.lock = threading.Lock()
        store.watch(self._wake)
        engine.watch(self._wake)

    def _wake(self, run_id: str):
        # Called in the writer's thread with the store locked, or on the loop that ended an attempt: never blocks.
        with self.lock:
            targets = [(loop, list(runs[run_id])) for loop, runs in self.waiting.items() if run_id in runs]
        for loop, wakes in targets:
            for wake in wakes:
                try:
                    loop.call_soon_threadsafe(wake.set)
                except RuntimeError:
                    pass  # The loop has closed; its followers are gone.

    async def follow(self, run_id: str, after: int, heartbeat: float) -> AsyncIterator[ProgressUpdate]:
        """Yield the run's stored events after seq `after` as they are committed, an empty update whenever `heartbeat`
        seconds pass without one, and a last update with ended=True once the run will have no more: it settled, it was
        removed, or it says running while no attempt here holds it. The first read is at once."""
        loop = asyncio.get_running_loop()
        wake = asyncio.Event()
        with self.lock:
            self.waiting.setdefault(loop, {}).setdefault(run_id, set()).add(wake)
        try:
            cursor = after
            read_at = None
            told_at = loop.time()
            while True:
                if read_at is not None:
                    try:
                        await asyncio.wait_for(wake.wait(), max(0, told_at + heartbeat - loop.time()))
                    except TimeoutError:
                        pass
                    spare = read_at + READ_SPACING - loop.time()
                    if spare > 0:
                        await asyncio.sleep(spare)
                # Cleared before the read: a commit while it runs wakes the next round instead of being lost.
                wake.clear()
                # Read before the events: an attempt that ends while they are read leaves its closing events for the
                # next round, which its end wakes.
                live = self.engine.executing(run_id)
                read_at = loop.time()
                try:
                    events, run = await asyncio.to_thread(self._read, run_id, cursor)
                except RunNotFound:
                    yield ProgressUpdate([], True)
                    return
                if events:
                    cursor = events[-1]["seq"]
                # A cancelling run with no attempt left only changes through an operator reconcile, and a running one
                # with none lost its last save: the next resume or cancel settles it (Engine.recover). Checked again
                # after the read too, so a run that started while it ran stays followed.
                ended = (run["status"] not in OPEN
                         or run["status"] != "created" and not live and not self.engine.executing(run_id))
                if events or ended or loop.time() >= told_at + heartbeat:
                    told_at = loop.time()
                    yield ProgressUpdate(events, ended)
                if ended:
                    return
        finally:
            with self.lock:
                runs = self.waiting.get(loop, {})
                runs.get(run_id, set()).discard(wake)
                if not runs.get(run_id, True):
                    del runs[run_id]
                if not runs:
                    self.waiting.pop(loop, None)

    def _read(self, run_id: str, cursor: int):
        # A terminal summary implies its closing events are already committed before the event query.
        run = self.store.summary(run_id)
        return self.store.events_after(run_id, cursor), run
