"""Calibration rounds from the console: the benchmark run from the workbench (under API session policy)."""
from __future__ import annotations

import asyncio
import threading
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from .benchmark import (DEFAULT_BUDGET, DEFAULT_DATASET, LIVE_STEP_TOKENS, MODEL_FINDINGS_SCHEMA, BenchmarkError, _live_budget,
                        answers_runner, arm_steps, load_dataset, run_benchmark, schedule, traditional_ast)
from .diagnostics import note_failure
from .domain import now
from .messages import zh

DATASETS = DEFAULT_DATASET.parent
DATA_POLICY = "A live round needs an explicit data policy"
THREE_FAMILIES = "a, b and c must be three saved models of three different families"
PROBE_FAILED = "A model did not answer the probe, so the round was not started"
PROBE = ("Probe before a calibration round: audit the provided code for security issues. Use stable issue locators from the "
         "input's issue_id_convention. Never claim to execute tools or reproduce vulnerabilities.")
FAILED = "Calibration round stopped by an unexpected error; the local diagnostics log has where"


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
    allowed_model_origins: list[str] = Field(default_factory=list, max_length=20)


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


def _estimate(profiles, jobs, earlier_rounds):
    """What a live round's jobs could be expected to charge: for every model step it asks, what that step's model was
    charged on average for each step it was sent in earlier completed rounds. None while any of a, b and c has no
    such step to go by. The debate's arbitration is a's step; the probes are not counted."""
    charged = {}
    for earlier in earlier_rounds:
        if earlier.get("status") != "completed":
            continue
        for record in earlier.get("records", []):
            for observation in record["observations"]:
                if observation.get("profile") and observation["response"]["model_calls"] > 0:
                    charged.setdefault(observation["profile"]["model_id"], []).append(observation["response"]["tokens"])
    per_step = {alias: charged.get(profile["model_id"]) for alias, profile in profiles.items()}
    if any(not tokens for tokens in per_step.values()):
        return None
    mean = {alias: sum(tokens) / len(tokens) for alias, tokens in per_step.items()}
    steps = [("a" if alias == "debate" else alias) for job in jobs for alias, _ in arm_steps(job["arm"]) if alias != "traditional"]
    return round(sum(mean[alias] for alias in steps))


def _new_round(data: RoundInput, saved_models, earlier_rounds):
    """A created round: its settings, the jobs it schedules and the most they could be charged. A live round keeps a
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
        by_id = {profile["id"]: profile for profile in saved_models}
        models = data.models or {}
        if set(models) != {"a", "b", "c"} or any(model_id not in by_id for model_id in models.values()):
            raise HTTPException(422, THREE_FAMILIES)
        created["profiles"] = {alias: by_id[models[alias]] for alias in "abc"}
        if len({profile["family"] for profile in created["profiles"].values()}) != 3:
            raise HTTPException(422, THREE_FAMILIES)
        budget = _live_budget(None)
    else:
        budget = dict(DEFAULT_BUDGET)
    estimated = _estimate(created["profiles"], jobs, earlier_rounds) if data.mode == "live" else None
    return created | {"budget": budget, "jobs": len(jobs), "worst_case_tokens": len(jobs) * budget["max_tokens"],
                      "estimated_tokens": estimated}


async def _probe(calibration_round, port):
    """Ask each of a, b and c one question of the round's own kind, through the port the round will send with: the
    formal findings schema on the first sample of its split. The alias and code of the first that fails, or None, and
    the tokens the probes were charged."""
    from .providers import ProviderError
    settings = calibration_round["settings"]
    dataset = load_dataset(DATASETS / settings["dataset"])
    sample = next(s for p in dataset["projects"] if p["split"] == settings["split"] for s in p["samples"])
    payload = {"input": sample["input"], "tool_context": traditional_ast(sample["input"]), "peer_reviews": []}
    policy = {"data_policy": settings["data_policy"], "allowed_model_origins": settings["allowed_model_origins"],
              "max_tokens": LIVE_STEP_TOKENS, "max_model_calls": 2, "timeout_seconds": 180, "response_schema": MODEL_FINDINGS_SCHEMA}
    runner, spent = answers_runner(port), 0
    for alias in "abc":
        try:
            answered = await runner(calibration_round["profiles"][alias], PROBE, payload, policy)
        except ProviderError as exc:
            return {"alias": alias, "code": exc.code}, spent + int(exc.usage.get("tokens") or 0)
        spent += int(answered["usage"].get("tokens") or 0)
    return None, spent


def _execute(store, calibration_round, cancel, port):
    """Run a started round to its end, saving each job's record as it finishes and the report once the round stops.
    A live round asks with the profiles it copied, under its own data policy, through the port it was probed with."""
    settings = calibration_round["settings"]
    live = {}
    if settings["mode"] == "live":
        live = {"profiles": calibration_round["profiles"], "model_port": port,
                "model_policy": {"data_policy": settings["data_policy"], "allowed_model_origins": settings["allowed_model_origins"]}}
    records = calibration_round["records"] = []

    def follow(record):
        records.append(record)
        store.save_calibration_round(calibration_round)

    try:
        report = run_benchmark(DATASETS / settings["dataset"], mode=settings["mode"], repetitions=settings["repetitions"],
                               seed=settings["seed"], split=settings["split"], max_round_tokens=calibration_round["max_round_tokens"],
                               cancel=cancel, on_record=follow, **live)
    except Exception as exc:
        # The record keeps fixed words; the exception's type and where it came from go to this machine's log only.
        note_failure(f"calibration round {calibration_round['id']}", exc)
        calibration_round.update(status="failed", error=FAILED, error_zh=zh(FAILED))
        store.save_calibration_round(calibration_round)
        return
    calibration_round["records"] = report["records"]
    # The records are kept once, beside the report; an export puts them back where the CLI writes them.
    calibration_round["report"] = {key: value for key, value in report.items() if key != "records"}
    # What the round was charged: its jobs, and the probes asked before it started.
    calibration_round["usage"] = {"tokens": sum(r["usage"]["tokens"] for r in report["records"]) + calibration_round.get("probe_tokens", 0)}
    calibration_round["status"] = "completed" if report["status"] == "completed" else "incomplete"
    store.save_calibration_round(calibration_round)


def calibration_router(store, engine, *, session):
    """session: the dependency that proves the local session and CSRF token. Every route here is the operator's;
    ADR 0001 gives a reviewer session no route it does not name."""
    router = APIRouter(prefix="/api/calibration-rounds", dependencies=[Depends(session)])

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

    tasks = {}

    @router.post("/{round_id}/start", status_code=202)
    async def start(round_id: str, data: StartInput):
        found = await asyncio.to_thread(store.calibration_round, round_id)
        if found is None:
            raise HTTPException(404, "Calibration round not found")
        if found["status"] != "created":
            raise HTTPException(409, "Calibration round already started")
        if found["settings"]["mode"] == "live":
            failed, spent = await _probe(found, engine.model_port)
            found["probe_tokens"] = found.get("probe_tokens", 0) + spent
            if failed is not None:
                await asyncio.to_thread(store.save_calibration_round, found)
                return JSONResponse({"detail": PROBE_FAILED, "detail_zh": zh(PROBE_FAILED), **failed}, status_code=409)
        found.update(status="running", max_round_tokens=data.confirmed_max_round_tokens, records=[])
        await asyncio.to_thread(store.save_calibration_round, found)
        cancel = threading.Event()
        tasks[round_id] = (asyncio.create_task(asyncio.to_thread(_execute, store, found, cancel, engine.model_port)), cancel)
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
