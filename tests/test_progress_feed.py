"""The progress feed: a run's stored events handed to a follower in sequence, woken by the store's commits and the end of an
attempt instead of a timer, and told when the run will have no more."""
import asyncio
import os
import uuid

import pytest

from vibe_audit.domain import RunInput
from vibe_audit.progress import ProgressFeed
from vibe_audit.service import Engine
from vibe_audit.store import Store


def event(seq):
    return {"seq":seq,"at":f"2026-12-09T00:00:{seq:02d}Z","stage":"intake","message":f"Event {seq}","level":"info","agent_id":None}


def a_run(status="running",events=()):
    run_id="run-"+uuid.uuid4().hex
    return {"id":run_id,"name":"feed","mode":"demo","status":status,"stage":"intake","created_at":"2026-12-09T00:00:00Z","updated_at":"",
            "manifest":{"name":"feed","mode":"demo","parent_run_id":None},"events":list(events),"usage":{"requests":0},"error":None}


class Attempts:
    """The engine as the feed sees it: which runs an attempt holds, and the end of one."""
    def __init__(self,*live):
        self.live=set(live)
        self.watchers=[]

    def executing(self,run_id):
        return run_id in self.live

    def watch(self,callback):
        self.watchers.append(callback)
        return lambda:self.watchers.remove(callback)

    def end(self,run_id):
        self.live.discard(run_id)
        for callback in list(self.watchers):
            callback(run_id)


async def updates(feed,run_id,after=0,heartbeat=15):
    return [update async for update in feed.follow(run_id,after,heartbeat)]


def backend_store(tmp_path,backend):
    url=os.getenv("VIBEAUDIT_TEST_DATABASE_URL") if backend=="postgres" else None
    if backend=="postgres" and not url:
        pytest.skip("Provide dedicated PostgreSQL integration database")
    return Store(tmp_path,url)


@pytest.mark.parametrize("backend",["sqlite","postgres"])
def test_the_store_tells_its_watchers_which_run_a_commit_wrote(tmp_path,backend):
    store=backend_store(tmp_path,backend)
    try:
        heard=[]
        unwatch=store.watch(heard.append)
        run=a_run(events=[event(1)])
        store.save(run)
        assert heard==[run["id"]]
        unwatch()
        store.save(run)
        assert heard==[run["id"]]
    finally:
        store.close()


@pytest.mark.parametrize("backend",["sqlite","postgres"])
def test_a_rolled_back_write_tells_no_one(tmp_path,backend):
    store=backend_store(tmp_path,backend)
    try:
        heard=[]
        store.watch(heard.append)
        run=a_run()
        with pytest.raises(RuntimeError):
            with store.transaction():
                store.save(run)
                raise RuntimeError("the job write after it failed")
        assert heard==[]
    finally:
        store.close()


@pytest.mark.parametrize("backend",["sqlite","postgres"])
def test_removing_runs_tells_each_of_them(tmp_path,backend):
    store=backend_store(tmp_path,backend)
    try:
        old=[a_run(status="completed") for _ in range(2)]
        kept=a_run()
        for run in [*old,kept]:
            store.save(run)
        heard=[]
        store.watch(heard.append)
        store.delete_run(kept["id"])
        assert heard==[kept["id"]]
        heard.clear()
        # A shared PostgreSQL test database may hold other tests' completed runs too: each one pruned is told.
        pruned=store.prune_runs("9999-01-01T00:00:00Z")
        assert {run["id"] for run in old}<=set(pruned) and kept["id"] not in pruned
        assert sorted(heard)==sorted(pruned)
    finally:
        store.close()


@pytest.mark.parametrize("backend",["sqlite","postgres"])
def test_a_failing_watcher_neither_fails_the_save_nor_silences_the_others(tmp_path,backend):
    store=backend_store(tmp_path,backend)
    try:
        def broken(run_id):
            raise RuntimeError("a watcher bug")
        heard=[]
        store.watch(broken)
        store.watch(heard.append)
        run=a_run(events=[event(1)])
        store.save(run)
        assert heard==[run["id"]]
        assert [e["seq"] for e in store.get(run["id"])["events"]]==[1]
    finally:
        store.close()


async def test_the_engine_tells_its_watchers_when_an_attempt_has_ended(tmp_path):
    store=Store(tmp_path)
    try:
        engine=Engine(store)
        heard=[]
        engine.watch(lambda run_id:heard.append((run_id,engine.executing(run_id))))
        run=engine.create(RunInput(name="Feed demo"))
        engine.start(run["id"])
        await engine.tasks[run["id"]]
        await asyncio.sleep(0)
        # Told once, after the attempt no longer counts as executing.
        assert heard==[(run["id"],False)]
    finally:
        store.close()


async def test_a_running_run_no_attempt_holds_ends_at_once(tmp_path):
    store=Store(tmp_path)
    try:
        run=a_run(events=[event(1),event(2)])
        store.save(run)
        got=await asyncio.wait_for(updates(ProgressFeed(store,Attempts()),run["id"],after=1),1)
        # The events after the cursor still reach the follower before it is told the run has ended.
        assert [[e["seq"] for e in u.events] for u in got]==[[2]]
        assert got[-1].ended
    finally:
        store.close()


async def test_a_commit_in_another_thread_reaches_the_follower_long_before_the_heartbeat(tmp_path):
    store=Store(tmp_path)
    try:
        run=a_run(events=[event(1)])
        store.save(run)
        follow=ProgressFeed(store,Attempts(run["id"])).follow(run["id"],1,15)
        first=asyncio.ensure_future(anext(follow))
        await asyncio.sleep(.1)
        assert not first.done()
        run["events"].append(event(2))
        await asyncio.to_thread(store.save,run)
        update=await asyncio.wait_for(first,1)
        assert [e["seq"] for e in update.events]==[2] and not update.ended
        await follow.aclose()
    finally:
        store.close()


async def test_a_quiet_run_yields_an_empty_update_each_heartbeat(tmp_path):
    store=Store(tmp_path)
    try:
        run=a_run(events=[event(1)])
        store.save(run)
        follow=ProgressFeed(store,Attempts(run["id"])).follow(run["id"],1,.3)
        for _ in range(2):
            update=await asyncio.wait_for(anext(follow),2)
            assert update.events==[] and not update.ended
        await follow.aclose()
    finally:
        store.close()


async def test_the_closing_events_of_an_attempt_reach_the_follower_before_the_end(tmp_path):
    store=Store(tmp_path)
    try:
        run=a_run(events=[event(1)])
        store.save(run)
        class Ending(Attempts):
            armed=False
            def executing(self,run_id):
                if self.armed:
                    # The attempt saves its closing event and ends, but its status never reached the store.
                    self.armed=False
                    run["events"].append(event(2))
                    store.save(run)
                    self.end(run_id)
                return super().executing(run_id)
        attempts=Ending(run["id"])
        follow=ProgressFeed(store,attempts).follow(run["id"],0,15)
        assert [e["seq"] for e in (await asyncio.wait_for(anext(follow),1)).events]==[1]
        attempts.armed=True
        # Any commit wakes the next round; the attempt ends just as that round looks at it.
        await asyncio.to_thread(store.save,run)
        got=[update async for update in follow]
        assert [[e["seq"] for e in u.events] for u in got]==[[2]]
        assert got[-1].ended
    finally:
        store.close()


async def test_a_removed_run_ends_its_followers(tmp_path):
    store=Store(tmp_path)
    try:
        run=a_run(events=[event(1)])
        store.save(run)
        follow=ProgressFeed(store,Attempts(run["id"])).follow(run["id"],1,15)
        pending=asyncio.ensure_future(anext(follow))
        await asyncio.sleep(.1)
        await asyncio.to_thread(store.delete_run,run["id"])
        update=await asyncio.wait_for(pending,1)
        assert update.events==[] and update.ended
    finally:
        store.close()


async def test_a_cancelled_follower_leaves_nothing_waiting(tmp_path):
    store=Store(tmp_path)
    try:
        run=a_run()
        store.save(run)
        feed=ProgressFeed(store,Attempts(run["id"]))
        async def drain():
            async for _ in feed.follow(run["id"],0,15):
                pass
        task=asyncio.ensure_future(drain())
        await asyncio.sleep(.1)
        assert feed.waiting
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert feed.waiting=={}
    finally:
        store.close()


def test_one_store_serves_followers_on_one_event_loop_after_another(tmp_path):
    store=Store(tmp_path)
    try:
        feed=ProgressFeed(store,Attempts())
        for _ in range(2):
            run=a_run(events=[event(1)])
            store.save(run)
            feed.engine.live.add(run["id"])
            async def follow_one():
                follow=feed.follow(run["id"],1,15)
                pending=asyncio.ensure_future(anext(follow))
                await asyncio.sleep(.1)
                run["events"].append(event(2))
                await asyncio.to_thread(store.save,run)
                update=await asyncio.wait_for(pending,1)
                await follow.aclose()
                return [e["seq"] for e in update.events]
            assert asyncio.run(follow_one())==[2]
    finally:
        store.close()


async def test_an_idle_follower_reads_nothing_after_its_first_read(tmp_path,monkeypatch):
    store=Store(tmp_path)
    try:
        run=a_run(events=[event(1)])
        store.save(run)
        reads=[]
        for name in ("events_after","summary"):
            read=getattr(store,name)
            monkeypatch.setattr(store,name,lambda *a,read=read,name=name:reads.append(name) or read(*a))
        follow=ProgressFeed(store,Attempts(run["id"])).follow(run["id"],1,15)
        pending=asyncio.ensure_future(anext(follow))
        await asyncio.sleep(1.2)
        assert sorted(reads)==["events_after","summary"]
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
    finally:
        store.close()


def test_console_enforces_event_stream_limits_and_releases_slots(tmp_path):
    from vibe_audit.api import MAX_STREAMS_PER_SESSION, MAX_STREAMS_TOTAL, _Console
    from vibe_audit.settings import Settings

    store = Store(tmp_path)
    try:
        console = _Console(Settings.from_environ({}, data_dir=tmp_path), store, Attempts(), testing=True)
        for _ in range(MAX_STREAMS_PER_SESSION):
            assert console.acquire_stream("s1") is True
        assert console.acquire_stream("s1") is False
        console.release_stream("s1")
        assert console.acquire_stream("s1") is True
        for i in range(2, 6):
            for _ in range(MAX_STREAMS_PER_SESSION):
                if console.active_streams < MAX_STREAMS_TOTAL:
                    assert console.acquire_stream(f"s{i}") is True
        assert console.active_streams == MAX_STREAMS_TOTAL
        assert console.acquire_stream("s-extra") is False
        console.release_stream("s1")
        assert console.acquire_stream("s-extra") is True
    finally:
        store.close()
