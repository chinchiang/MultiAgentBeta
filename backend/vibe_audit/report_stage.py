"""Check evidence integrity and attribute the report to the retained answers."""

from __future__ import annotations

import asyncio
import json

from .policy import PolicyError
from .stage_answers import KEPT_UNDER
from .contracts import SEVERITY_RANK, ReportOrderProposal


async def execute(run, *, note, stage_answers, store):
    for record in run["artifacts"]:
        await asyncio.to_thread(store.evidence, record, run["id"])
    ids = {a["id"] for a in run["artifacts"]}
    if any(not set(f["evidence_ids"]) <= ids for f in run["findings"]):
        raise PolicyError("Finding references evidence outside this run")
    for execution in run["executions"]:
        if execution["status"] in {"inconclusive", "blocked", "execution_error", "outcome_unknown"}:
            run["gaps"].append(
                f"{execution['case_id']}: {execution['status']} — {execution.get('reason', 'Missing verification evidence')}"
            )
    run["gaps"] = list(dict.fromkeys(str(g) for g in run["gaps"]))
    run["limitations"] = list(dict.fromkeys(str(item) for item in run.get("limitations", [])))
    stage = stage_answers(run)
    reporter = stage.seat("reporter")
    from .providers import MAX_PAYLOAD_BYTES

    # Ordering needs what each finding is, not its full text: a bounded summary keeps the last stage within the payload limit.
    # In id order, so a resumed stage asks the very question it asked before.
    summary = {
        "findings": [
            {
                **{k: f.get(k) for k in ("id", "title", "severity", "state", "file", "line", "cwe", "threat_ids")},
                "description": str(f.get("description") or "")[:300],
                "sources": len(f.get("agent_ids", [])),
            }
            for f in sorted(run["findings"], key=lambda f: f["id"])
        ]
    }
    # A run ordered before the reporter's answer was kept resumes on the order it recorded, unasked.
    ordered_earlier = run.get("report_order") and KEPT_UNDER["reporter"] not in run.get("model_outputs", {})
    if (
        reporter
        and run["mode"] == "live"
        and not ordered_earlier
        and len(json.dumps(summary, ensure_ascii=False).encode()) > MAX_PAYLOAD_BYTES
    ):
        gap = "Reporter ordering skipped: the finding summaries exceed the model payload limit; findings keep their recorded order"
        if gap not in run["gaps"]:
            run["gaps"].append(gap)
    elif reporter and run["mode"] == "live" and not ordered_earlier:
        # Asked again, the order stands only once its answer passes, so a failure leaves no earlier order to resume on.
        run.pop("report_order", None)
        crossed = False
        async with stage.answer(
            reporter,
            "Order every existing finding ID for the report. Do not add, remove, rename or alter findings or evidence.",
            summary,
            ReportOrderProposal,
        ) as answer:
            order = answer.data
            ids = order["finding_ids"]
            if len(ids) != len(run["findings"]) or set(ids) != {f["id"] for f in run["findings"]}:
                raise PolicyError("Reporter must preserve every existing finding exactly once")
            # The reporter orders findings within a severity only: source text it reads could ask it to bury a severe one.
            run["findings"].sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], ids.index(f["id"])))
            crossed = [f["id"] for f in run["findings"]] != ids
            # Recorded once applied: a resumed stage takes a recorded order without asking again.
            run["report_order"] = order
        if crossed:
            await note(run, "The reporter's order moved findings across severities; it was applied within each severity only", "warning")
    run["report_note"] = (
        "SYNTHETIC DEMO ONLY: not real model or application validation"
        if run["mode"] == "demo"
        else "Results cover only executed cases and available evidence; unresolved gaps remain visible"
    )
    await note(run, "Evidence attribution and integrity verified for report")
