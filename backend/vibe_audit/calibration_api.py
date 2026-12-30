"""Calibration rounds from the console: the benchmark run from the workbench (under API session policy)."""
from __future__ import annotations

import asyncio
import copy
import json
import threading
import uuid
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from .benchmark import (ALIASES, DEFAULT_BUDGET, DEFAULT_DATASET, LIVE_STEP_TOKENS, MODEL_FINDINGS_SCHEMA, BenchmarkError, live_budget,
                        live_profiles, answers_runner, estimate_live_tokens, heterogeneous_ready, load_dataset, run_benchmark, schedule,
                        traditional_ast)
from .diagnostics import note_failure
from .domain import now
from .messages import zh

DATASETS = DEFAULT_DATASET.parent
DATA_POLICY = "A live round needs an explicit data policy"
REAL_PROVIDERS = "A live round asks real providers, not the demo"
ORIGINS = "A live round lists the model origins it may reach"
THREE_FAMILIES = "a, b and c must be three saved models of three different families"
PROBES_USED_LIMIT = "The probes left less than one job's allocation of the round's token limit, so it was not started"
CANCELLED_BEFORE_START = "Calibration round cancelled before it started"
LIMIT_TOO_LOW = "The confirmed token limit cannot pay for the probes and one job, so the round was not started"
PROBE_FAILED = "A model did not answer the probe, so the round was not started"
PROBE = ("Probe before a calibration round: audit the provided code for security issues. Use stable issue locators from the "
         "input's issue_id_convention. Never claim to execute tools or reproduce vulnerabilities.")
FAILED = "Calibration round stopped by an unexpected error; the local diagnostics log has where"
RESTARTED = "Controller restarted during the calibration round; start a new round"
# The statuses of a round being probed or run: one at a time, and none of them may be deleted.
RUNNING = {"starting", "running"}
# The statuses a round can still add records in; a created round stays followed until it starts.
OPEN = {"created"} | RUNNING
# The least time between two reads of one stream: a round saving many records at once is read twice a second at most.
READ_SPACING = .5


class RoundInput(BaseModel):
    """What the operator chooses for a calibration round before it is started."""
    model_config = ConfigDict(extra="forbid")
    dataset: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,120}\.json$")
    mode: Literal["synthetic", "local_tools", "live"]
    split: Literal["train", "validation", "test"] = "test"
    seed: int = 731
    repetitions: int = Field(default=3, ge=1, le=100)
    # A live round only: the saved model settings that answer as a, b and c, and the data policy they are sent under.
    models: dict[str, str] | None = None
    data_policy: Literal["local_only", "cloud_allowed"] | None = None
    allowed_model_origins: list[str] | None = Field(default=None, max_length=20)


class StartInput(BaseModel):
    """The round's token limit, as the operator confirmed it after reading the worst case."""
    model_config = ConfigDict(extra="forbid")
    confirmed_max_round_tokens: int = Field(gt=0)


def _datasets():
    """The datasets a round may use: the JSON files directly in benchmarks/ that load as a benchmark dataset."""
    found = []
    for path in sorted(DATASETS.glob("*.json")):
        try:
            dataset = load_dataset(path)
        except (BenchmarkError, ValueError):
            continue
        samples = {split: 0 for split in ("train", "validation", "test")}
        for project in dataset["projects"]:
            samples[project["split"]] += len(project["samples"])
        found.append({"file": path.name, "id": dataset["id"], "synthetic": dataset["synthetic"], "samples": samples})
    return found


def _new_round(data: RoundInput, saved_models, earlier_rounds):
    """A created round: its settings, the jobs it schedules and the most they could be charged (a live round's probes
    not included: they are charged before its jobs, out of the same confirmed limit). A live round keeps a
    copy of the three saved model settings it asks with, so a later edit to a setting changes nothing it sends."""
    if data.dataset not in {d["file"] for d in _datasets()}:
        raise HTTPException(422, "Choose one of the datasets in benchmarks/")
    try:
        jobs = schedule(load_dataset(DATASETS / data.dataset), data.repetitions, data.seed, data.split)
    except BenchmarkError as exc:
        raise HTTPException(422, str(exc)) from None
    created = {"id": "round-" + uuid.uuid4().hex[:12], "status": "created", "created_at": now(), "settings": data.model_dump()}
    if data.mode == "live":
        if data.data_policy is None:
            raise HTTPException(422, DATA_POLICY)
        if not data.allowed_model_origins:
            raise HTTPException(422, ORIGINS)
        by_id = {profile["id"]: profile for profile in saved_models}
        models = data.models or {}
        if set(models) != set(ALIASES) or any(model_id not in by_id for model_id in models.values()):
            raise HTTPException(422, THREE_FAMILIES)
        created["profiles"] = {alias: by_id[models[alias]] for alias in ALIASES}
        # The rules the live run itself applies, checked now so a round that could not answer every arm is never created.
        try:
            live_profiles(created["profiles"])
        except BenchmarkError:
            raise HTTPException(422, REAL_PROVIDERS) from None
        if not heterogeneous_ready(created["profiles"]):
            raise HTTPException(422, THREE_FAMILIES)
        budget = live_budget(None)
    else:
        budget = dict(DEFAULT_BUDGET)
    # Only completed rounds say what their models were charged for a whole step; the probes are not counted.
    completed = [record for earlier in earlier_rounds if earlier.get("status") == "completed" for record in earlier.get("records", [])]
    estimated = estimate_live_tokens(created["profiles"], jobs, completed) if data.mode == "live" else None
    return created | {"budget": budget, "jobs": len(jobs), "worst_case_tokens": len(jobs) * budget["max_tokens"],
                      "estimated_tokens": estimated}


def _probes_at_most(calibration_round):
    """The most a round's probes could be charged before its jobs: one probe for each of a, b and c, each held to one
    live step's tokens. Nothing for a round that asks no model."""
    return len(ALIASES) * LIVE_STEP_TOKENS if calibration_round["settings"]["mode"] == "live" else 0


def _model_policy(settings):
    """Where a live round's code may be sent, as the operator stated it: the probes and the run ask under the same."""
    return {"data_policy": settings["data_policy"], "allowed_model_origins": settings["allowed_model_origins"]}


async def _probe(calibration_round, port, cancelled):
    """Ask each of a, b and c one question of the round's own kind, through the port the round will send with: the
    formal findings schema on the first sample of its split. The alias and code of the first that fails, or None.
    Each probe's tokens are charged to the round's probe_tokens as it ends, so a probe that breaks later loses none
    of what the earlier ones spent. Once cancelled is set, no further model is asked and the result is
    CANCELLED_BEFORE_START; the probe in flight runs to its end."""
    from .providers import ProviderError
    settings = calibration_round["settings"]
    # Reading and parsing a file run off the event loop, as every other blocking step of a request does.
    dataset = await asyncio.to_thread(load_dataset, DATASETS / settings["dataset"])
    sample = next(s for p in dataset["projects"] if p["split"] == settings["split"] for s in p["samples"])
    payload = {"input": sample["input"], "tool_context": await asyncio.to_thread(traditional_ast, sample["input"]), "peer_reviews": []}
    policy = {**_model_policy(settings), "max_tokens": LIVE_STEP_TOKENS, "max_model_calls": 2, "timeout_seconds": 180, "response_schema": MODEL_FINDINGS_SCHEMA}
    runner = answers_runner(port)
    for alias in ALIASES:
        if cancelled.is_set():
            return CANCELLED_BEFORE_START
        try:
            answered = await runner(calibration_round["profiles"][alias], PROBE, payload, policy)
        except ProviderError as exc:
            calibration_round["probe_tokens"] = calibration_round.get("probe_tokens", 0) + int(exc.usage.get("tokens") or 0)
            return {"alias": alias, "code": exc.code}
        calibration_round["probe_tokens"] = calibration_round.get("probe_tokens", 0) + int(answered["usage"].get("tokens") or 0)
    return CANCELLED_BEFORE_START if cancelled.is_set() else None


def _charged(calibration_round):
    """What the round has been charged so far: its probes and the jobs whose records it holds."""
    return {"tokens": calibration_round.get("probe_tokens", 0) + sum(r["usage"]["tokens"] for r in calibration_round.get("records", []))}


def _end(calibration_round, status, reason, *, usage_known=True):
    """End the round with a fixed reason, in both languages, and what it has been charged. usage_known=False marks
    that something in progress when it ended may have spent more than its records hold."""
    calibration_round.update(status=status, error=reason, error_zh=zh(reason), usage=_charged(calibration_round))
    if not usage_known:
        calibration_round["usage"]["tokens_known"] = False


def _run_round(save, calibration_round, cancel, port):
    """Run a started round to its end, saving each job's record as it finishes and the report once the round stops.
    A live round asks with the profiles it copied, under its own data policy, through the port it was probed with.
    save(round) stores the round and wakes its event streams."""
    settings = calibration_round["settings"]
    # The probes were charged to the round, so the jobs get what is left of the limit the operator confirmed.
    jobs_limit = calibration_round["max_round_tokens"] - calibration_round.get("probe_tokens", 0)
    live = {}
    if settings["mode"] == "live":
        live = {"profiles": calibration_round["profiles"], "model_port": port,
                "model_policy": _model_policy(settings)}
    records = calibration_round["records"] = []

    def follow(record):
        records.append(record)
        save(calibration_round)

    try:
        report = run_benchmark(DATASETS / settings["dataset"], mode=settings["mode"], repetitions=settings["repetitions"],
                               seed=settings["seed"], split=settings["split"], max_round_tokens=jobs_limit,
                               cancel=cancel, on_record=follow, **live)
    except Exception as exc:
        # The record keeps fixed words; the exception's type and where it came from go to this machine's log only.
        note_failure(f"calibration round {calibration_round['id']}", exc)
        # A live run may have had a model call in flight, whose spending was never metered; the other modes ask none.
        _end(calibration_round, "failed", FAILED, usage_known=settings["mode"] != "live")
        save(calibration_round)
        return
    calibration_round["records"] = report["records"]
    # The records are kept once, beside the report; an export puts them back where the CLI writes them.
    calibration_round["report"] = {key: value for key, value in report.items() if key != "records"}
    calibration_round["usage"] = _charged(calibration_round)
    calibration_round["status"] = "completed" if report["status"] == "completed" else "incomplete"
    save(calibration_round)


class _Wakes:
    """Each open event stream's wake, by round. A round's run saves from its own thread, and a wake reaches the
    stream's loop only through call_soon_threadsafe; one controller writes these rounds, so an in-process wake is
    the whole story, and a read every heartbeat still catches a save that told no one."""

    def __init__(self):
        self.waiting: dict[str, set] = {}
        self.lock = threading.Lock()

    def add(self, round_id):
        entry = (asyncio.get_running_loop(), asyncio.Event())
        with self.lock:
            self.waiting.setdefault(round_id, set()).add(entry)
        return entry

    def discard(self, round_id, entry):
        with self.lock:
            followers = self.waiting.get(round_id, set())
            followers.discard(entry)
            if not followers:
                self.waiting.pop(round_id, None)

    def wake(self, round_id):
        with self.lock:
            followers = list(self.waiting.get(round_id, ()))
        for loop, event in followers:
            try:
                loop.call_soon_threadsafe(event.set)
            except RuntimeError:
                pass  # The loop has closed; its stream is gone.


def _close_interrupted(store):
    """Close the rounds a stopped controller left starting or running: their runs ended with it. What their records
    hold is known; a probe or job in progress at the stop may have spent more, which was never recorded."""
    for left in store.calibration_rounds():
        if left["status"] in RUNNING:
            _end(left, "incomplete", RESTARTED, usage_known=False)
            store.save_calibration_round(left)


def calibration_router(store, engine, *, session, streams, heartbeat, max_cursor):
    """session: the dependency that proves the local session and CSRF token. streams: the console, which counts the
    open event streams against its limits and says whether a request's session still holds. heartbeat() is how long
    an open stream with nothing new waits before it sends a heartbeat, and max_cursor the largest Last-Event-ID read
    as a number, both as a run's streams have them. Every route here is the operator's; ADR 0001 gives a reviewer
    session no route it does not name."""
    tasks = {}
    # The rounds whose start is probing, each with the event a cancel sets; all on the event loop.
    probing = {}
    wakes = _Wakes()

    def save(calibration_round):
        store.save_calibration_round(calibration_round)
        wakes.wake(calibration_round["id"])

    async def _found(round_id):
        """The stored round, or a 404 for a round this store does not hold."""
        found = await asyncio.to_thread(store.calibration_round, round_id)
        if found is None:
            raise HTTPException(404, "Calibration round not found")
        return found

    @asynccontextmanager
    async def shutdown(app):
        yield
        # A round still running is stopped as a cancel stops it, and saved, before the app closes the store under it:
        # FastAPI nests an included router's lifespan inside the app's, so this ends first.
        for _task, cancel in tasks.values():
            cancel.set()
        await asyncio.gather(*(task for task, _cancel in tasks.values()), return_exceptions=True)

    router = APIRouter(prefix="/api/calibration-rounds", dependencies=[Depends(session)], lifespan=shutdown)
    # The engine has claimed this data's controller by now, so no other process is running these rounds.
    _close_interrupted(store)

    @router.get("/datasets")
    async def datasets():
        return {"datasets": await asyncio.to_thread(_datasets)}

    @router.post("", status_code=201)
    async def create(data: RoundInput):
        saved_models = await asyncio.to_thread(store.settings, "model")
        earlier_rounds = await asyncio.to_thread(store.calibration_rounds)
        created = await asyncio.to_thread(_new_round, data, saved_models, earlier_rounds)
        await asyncio.to_thread(store.save_calibration_round, created)
        return created

    # Checking that a round is still created and marking it as starting happen under one lock, so two starts sent at
    # once cannot both pass the check and probe, and pay for, the same round twice.
    starting = asyncio.Lock()

    @router.post("/{round_id}/start", status_code=202)
    async def start(round_id: str, data: StartInput):
        async with starting:
            found = await _found(round_id)
            if found["status"] != "created":
                raise HTTPException(409, "Calibration round already started")
            # One round at a time, so its token limit is the only thing spending against the confirmed budget.
            others = await asyncio.to_thread(store.calibration_rounds)
            if any(other["status"] in RUNNING for other in others if other["id"] != round_id):
                raise HTTPException(409, "Another calibration round is running")
            # Refused before any model is asked: a limit that the probes could use up leaves no job to start.
            if data.confirmed_max_round_tokens < _probes_at_most(found) + found["budget"]["max_tokens"]:
                raise HTTPException(409, LIMIT_TOO_LOW)
            found["status"] = "starting"
            await asyncio.to_thread(store.save_calibration_round, found)
        if found["settings"]["mode"] == "live":
            try:
                probing[round_id] = asyncio.Event()
                failed = await _probe(found, engine.model_port, probing[round_id])
            except Exception as exc:
                # Anything but a model's own error: the round ends failed, as a broken run does, rather than starting forever.
                note_failure(f"calibration round {round_id} probe", exc)
                # What the probes before it spent is known; what the call that broke spent was never metered.
                _end(found, "failed", FAILED, usage_known=False)
                await asyncio.to_thread(store.save_calibration_round, found)
                raise HTTPException(409, FAILED) from None
            finally:
                probing.pop(round_id, None)
            found["usage"] = _charged(found)
            refusal = (dict(detail=CANCELLED_BEFORE_START, detail_zh=zh(CANCELLED_BEFORE_START)) if failed == CANCELLED_BEFORE_START
                       else dict(detail=PROBE_FAILED, detail_zh=zh(PROBE_FAILED), **failed) if failed is not None
                       # The start was refused unless the limit covered the probes at their most; this holds only if
                       # they were charged more than that, and keeps a round that could start no job from starting.
                       else dict(detail=PROBES_USED_LIMIT, detail_zh=zh(PROBES_USED_LIMIT))
                       if data.confirmed_max_round_tokens - found["probe_tokens"] < found["budget"]["max_tokens"] else None)
            if refusal is not None:
                # Not started: the round can be started again once the operator has looked at why.
                found["status"] = "created"
                await asyncio.to_thread(store.save_calibration_round, found)
                return JSONResponse(refusal, status_code=409)
        found.update(status="running", max_round_tokens=data.confirmed_max_round_tokens, records=[])
        await asyncio.to_thread(store.save_calibration_round, found)
        # The background run changes found as it goes; the response is the round as it was when it started.
        started = copy.deepcopy(found)
        cancel = threading.Event()
        task = asyncio.create_task(asyncio.to_thread(_run_round, save, found, cancel, engine.model_port))
        tasks[round_id] = (task, cancel)
        # A round's run ends once, so its entry goes when it does: tasks holds only the rounds still running.
        task.add_done_callback(lambda done: tasks.pop(round_id) if tasks.get(round_id, (None,))[0] is done else None)
        return started

    @router.post("/{round_id}/cancel", status_code=202)
    async def cancel(round_id: str):
        """Start no further job; the one in progress runs to its end, and the round then ends incomplete. A round still
        being probed asks no further model, starts no job and goes back to created."""
        if round_id in probing:
            probing[round_id].set()
            return {"id": round_id, "cancel_requested": True}
        running = tasks.get(round_id)
        if running is None or running[0].done():
            raise HTTPException(409, "Calibration round is not running")
        running[1].set()
        return {"id": round_id, "cancel_requested": True}

    @router.get("/{round_id}/export")
    async def export(round_id: str, file: Literal["report.json", "results.jsonl"] = Query()):
        """A finished round's report or records, written as the benchmark CLI writes them to --output."""
        found = await _found(round_id)
        if "report" not in found:
            raise HTTPException(409, "Calibration round has no report to export")
        if file == "report.json":
            body = json.dumps({**found["report"], "records": found["records"]}, ensure_ascii=False, indent=2) + "\n"
            media = "application/json"
        else:
            body = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in found["records"])
            media = "application/x-ndjson"
        return Response(body, media_type=media,
                        headers={"Content-Disposition": f'attachment; filename="{round_id}-{file}"'})

    @router.post("/{round_id}/delete")
    async def delete(round_id: str):
        # Under the start lock, so a round cannot be started between this check and its removal.
        async with starting:
            found = await _found(round_id)
            # A round's run saves it last of all, so until then it reads as starting or running: removed earlier, that
            # save would bring it back.
            if found["status"] in RUNNING:
                raise HTTPException(409, "Stop the calibration round before deleting it")
            await asyncio.to_thread(store.delete_calibration_round, round_id)
        # A stream of the round ends once it reads that the round is gone.
        wakes.wake(round_id)
        return {"deleted": round_id}

    @router.get("/{round_id}/events")
    async def events(round_id: str, request: Request):
        """Each job's record as the round saves it, numbered from 1, then done once the round will have no more.
        Last-Event-ID: n starts after the nth record."""
        await _found(round_id)
        try:
            after = min(max(0, int(request.headers.get("last-event-id", "0"))), max_cursor)
        except ValueError:
            after = 0
        sid = request.cookies.get("vibeaudit_session", "")
        if not streams.acquire_stream(sid):
            raise HTTPException(429, "Too many active event streams")

        async def stream():
            loop, wake = entry = wakes.add(round_id)
            try:
                cursor, idle, read_at = after, False, None
                while True:
                    # Rechecked before each batch, a heartbeat included.
                    if streams.current_session(request) is None:
                        yield "event: expired\ndata: {}\n\n"
                        return
                    if await request.is_disconnected():
                        return
                    if idle:
                        yield ": heartbeat\n\n"
                    if read_at is not None and (spare := read_at + READ_SPACING - loop.time()) > 0:
                        await asyncio.sleep(spare)
                    # Cleared before the read: a save while it runs wakes the next round instead of being lost.
                    wake.clear()
                    read_at = loop.time()
                    found = await asyncio.to_thread(store.calibration_round, round_id)
                    records = [] if found is None else found.get("records", [])
                    for number, record in enumerate(records[cursor:], start=cursor + 1):
                        yield f"id: {number}\nevent: record\ndata: {json.dumps(record, ensure_ascii=False)}\n\n"
                    cursor = max(cursor, len(records))
                    if found is None or found["status"] not in OPEN:
                        yield "event: done\ndata: {}\n\n"
                        return
                    try:
                        await asyncio.wait_for(wake.wait(), heartbeat())
                        idle = False
                    except TimeoutError:
                        idle = True
            finally:
                wakes.discard(round_id, entry)
                streams.release_stream(sid)
        return StreamingResponse(stream(), media_type="text/event-stream")

    @router.get("")
    async def rounds():
        return {"rounds": await asyncio.to_thread(store.calibration_rounds)}

    @router.get("/{round_id}")
    async def calibration_round(round_id: str):
        found = await _found(round_id)
        return found

    return router
