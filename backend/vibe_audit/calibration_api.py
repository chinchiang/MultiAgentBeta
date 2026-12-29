"""Calibration rounds from the console: the benchmark run from the workbench (under API session policy)."""
from __future__ import annotations

import asyncio
import threading
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .benchmark import DEFAULT_BUDGET, DEFAULT_DATASET, BenchmarkError, load_dataset, run_benchmark, schedule
from .diagnostics import note_failure
from .domain import now
from .messages import zh

DATASETS = DEFAULT_DATASET.parent
FAILED = "Calibration round stopped by an unexpected error; the local diagnostics log has where"


class RoundInput(BaseModel):
    """What the operator chooses for a calibration round before it is started."""
    model_config = ConfigDict(extra="forbid")
    dataset: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,120}\.json$")
    mode: Literal["synthetic", "local_tools"]
    split: Literal["train", "validation", "test"] = "test"
    seed: int = 731
    repetitions: int = Field(default=3, ge=1, le=100)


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


def _new_round(data: RoundInput):
    """A created round: its settings, the jobs it schedules and the most they could be charged."""
    if data.dataset not in {d["file"] for d in _datasets()}:
        raise HTTPException(422, "Choose one of the datasets in benchmarks/")
    try:
        jobs = schedule(load_dataset(DATASETS / data.dataset), data.repetitions, data.seed, data.split)
    except BenchmarkError as exc:
        raise HTTPException(422, str(exc)) from None
    budget = dict(DEFAULT_BUDGET)
    return {"id": "round-" + uuid.uuid4().hex[:12], "status": "created", "created_at": now(), "settings": data.model_dump(),
            "budget": budget, "jobs": len(jobs), "worst_case_tokens": len(jobs) * budget["max_tokens"]}


def _execute(store, calibration_round, cancel):
    """Run a started round to its end, saving each job's record as it finishes and the report once the round stops."""
    settings = calibration_round["settings"]
    records = calibration_round["records"] = []

    def follow(record):
        records.append(record)
        store.save_calibration_round(calibration_round)

    try:
        report = run_benchmark(DATASETS / settings["dataset"], mode=settings["mode"], repetitions=settings["repetitions"],
                               seed=settings["seed"], split=settings["split"], max_round_tokens=calibration_round["max_round_tokens"],
                               cancel=cancel, on_record=follow)
    except Exception as exc:
        # The record keeps fixed words; the exception's type and where it came from go to this machine's log only.
        note_failure(f"calibration round {calibration_round['id']}", exc)
        calibration_round.update(status="failed", error=FAILED, error_zh=zh(FAILED))
        store.save_calibration_round(calibration_round)
        return
    calibration_round["records"] = report["records"]
    # The records are kept once, beside the report; an export puts them back where the CLI writes them.
    calibration_round["report"] = {key: value for key, value in report.items() if key != "records"}
    calibration_round["usage"] = {"tokens": sum(r["usage"]["tokens"] for r in report["records"])}
    calibration_round["status"] = "completed" if report["status"] == "completed" else "incomplete"
    store.save_calibration_round(calibration_round)


def calibration_router(store, *, session):
    """session: the dependency that proves the local session and CSRF token. Every route here is the operator's;
    ADR 0001 gives a reviewer session no route it does not name."""
    router = APIRouter(prefix="/api/calibration-rounds", dependencies=[Depends(session)])

    @router.get("/datasets")
    async def datasets():
        return {"datasets": await asyncio.to_thread(_datasets)}

    @router.post("", status_code=201)
    async def create(data: RoundInput):
        created = await asyncio.to_thread(_new_round, data)
        await asyncio.to_thread(store.save_calibration_round, created)
        return created

    tasks = {}

    @router.post("/{round_id}/start", status_code=202)
    async def start(round_id: str, data: StartInput):
        found = await asyncio.to_thread(store.calibration_round, round_id)
        if found is None:
            raise HTTPException(404, "Calibration round not found")
        if found["status"] != "created":
            raise HTTPException(409, "Calibration round already started")
        found.update(status="running", max_round_tokens=data.confirmed_max_round_tokens, records=[])
        await asyncio.to_thread(store.save_calibration_round, found)
        cancel = threading.Event()
        tasks[round_id] = (asyncio.create_task(asyncio.to_thread(_execute, store, found, cancel)), cancel)
        return found

    @router.get("")
    async def rounds():
        return {"rounds": await asyncio.to_thread(store.calibration_rounds)}

    @router.get("/{round_id}")
    async def calibration_round(round_id: str):
        found = await asyncio.to_thread(store.calibration_round, round_id)
        if found is None:
            raise HTTPException(404, "Calibration round not found")
        return found

    return router
