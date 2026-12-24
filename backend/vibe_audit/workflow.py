"""Run stages in order. The persisted run owns progress across restarts."""

import asyncio
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

STAGES = [
    "preflight",
    "whitebox",
    "adjudication",
    "threat_model",
    "case_design",
    "blackbox",
    "report",
]


class CaseApprovalRequired(Exception):
    """Model-designed cases wait for the operator to approve their exact sealed set before any request."""


class GraphState(TypedDict):
    run_id: str


async def execute(run, *, handlers, check, note, persist, discard):
    """Check before skipping a stage and again before recording completion."""
    graph = StateGraph(GraphState)
    previous = START
    for stage in STAGES:

        async def node(state, stage=stage):
            check(run)
            if stage in run.get("completed_stages", []):
                return state
            run["stage"] = stage
            await note(run, "Entering " + stage)
            await handlers[stage](run)
            check(run)
            run.setdefault("completed_stages", []).append(stage)
            await persist(run)
            if stage == "whitebox":
                await asyncio.to_thread(discard, run)
                await persist(run)
            return state

        graph.add_node(stage, node)
        graph.add_edge(previous, stage)
        previous = stage
    graph.add_edge(previous, END)
    await graph.compile().ainvoke({"run_id": run["id"]}, {"recursion_limit": 30})
