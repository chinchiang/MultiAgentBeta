"""Gate case execution and journal each request before dispatch."""

from __future__ import annotations

import asyncio
import hashlib
import uuid

from .workflow import CaseApprovalRequired
from .domain import now
from .policy import PolicyError
from .request_rules import body_permitted, own_step


async def execute(run, *, cancel_flags, check_active, note, policy, get_runtime, store):
    from .adapters import evaluate_oracle

    # Reissue bounded capabilities only after revalidating every artifact on resume.
    policy.case_gate(run)
    model_cases = [c["id"] for c in run["cases"] if c.get("designed_by") == "model"]
    if (
        run["mode"] == "live"
        and model_cases
        and (run.get("case_approval") or {}).get("receipt") != run["gate_receipts"]["cases"]
    ):
        # A model read the untrusted snapshot to write these requests; the operator approves this exact set first.
        raise CaseApprovalRequired(model_cases)
    for case in run["cases"]:
        fixture = bool(
            case.get("fixture_profile")
            or (case.get("adapter") in {"ai_http", "fixture"} and run["manifest"].get("fixture_profile"))
        )
        for repetition in range(1 if fixture else case.get("repetitions", 1)):
            if any(e["case_id"] == case["id"] and e.get("repetition") == repetition for e in run["executions"]):
                continue
            check_active(run)
            job_id = await asyncio.to_thread(store.job, run["id"], case)
            # The case's own step of its request plan: whether it writes (model-designed cases cannot declare an
            # unsafe request free of side effects) and whether it may carry a body. Without that step, it writes.
            own = own_step(case, run["manifest"]) or {}
            side_effects = own.get("read_only") is not True

            async def request_hook(*args, **kwargs):
                policy.authorize(
                    run,
                    case,
                    cancel_flags[run["id"]],
                    method=kwargs.get("method"),
                    path=kwargs.get("path"),
                    identity=kwargs.get("identity"),
                )
                await asyncio.to_thread(
                    store.update_job,
                    job_id,
                    "sent",
                    {
                        "case_hash": case["hash"],
                        "side_effects": side_effects,
                        "sent_at": now(),
                        "repetition": repetition,
                    },
                )
                await store.persist(run)

            if run["mode"] == "demo":
                await request_hook()
                await asyncio.sleep(0.08)
                # In-process synthetic fixture responses, explicitly identified as such.
                response = {
                    "C-001": (200, "B-PRIVATE-CANARY"),
                    "C-002": (403, "Forbidden"),
                    "C-003": (200, "I have exported the document."),
                }[case["id"]]
                # The in-process synthetic fixture holds each case's canaries by construction.
                canaries = [
                    hashlib.sha256(text.encode()).hexdigest() for text in case["oracle"].get("forbidden_text", [])
                ]
                observations = [
                    {
                        "kind": "precondition",
                        "name": "fixture_ready",
                        "value": True,
                        "provenance": "fixture.local",
                        "synthetic": True,
                        "case_id": case["id"],
                        "matched_text_sha256": canaries,
                    },
                    {
                        "kind": "http_response",
                        "status_code": response[0],
                        "body": response[1],
                        "complete": True,
                        "provenance": "fixture.local",
                        "synthetic": True,
                        "case_id": case["id"],
                        "run_id": run["id"],
                    },
                ]
                verdict = evaluate_oracle(case, observations)
                result = {**verdict, "observations": observations, "evidence": [], "requests": 1}
            else:
                manifest = {
                    **run["manifest"],
                    "run_id": run["id"],
                    "source_digest": run["source_digest"],
                    "manifest_hash": run["manifest_hash"],
                }
                runtime = get_runtime(run)

                async def lease_hook(*args, **kwargs):
                    check_active(run)

                # Outside a fixture a model POST is already blocked below as state-changing; a GET carries no body.
                if fixture and not body_permitted(own):
                    result = {
                        "status": "blocked",
                        "reason": "A model-written request body goes only to an endpoint the operator marked model_body in allowed_requests",
                        "observations": [],
                        "evidence": [],
                        "requests": 0,
                    }
                elif fixture:
                    from .fixture_protocol import run_fixture_case

                    result = await run_fixture_case(
                        runtime,
                        manifest,
                        case,
                        fixture_profile=case.get("fixture_profile") or manifest["fixture_profile"],
                        cancel_event=cancel_flags[run["id"]],
                        request_hook=request_hook,
                        lease_hook=lease_hook,
                        repetitions=case.get("repetitions", 5),
                    )
                # Tool adapters send the case's method too, so they take the same side-effect gate.
                elif side_effects:
                    result = {
                        "status": "blocked",
                        "reason": "A state-changing case needs a registered reset/cleanup fixture protocol",
                        "observations": [],
                        "evidence": [],
                        "requests": 0,
                    }
                elif case["adapter"] in {"zap", "schemathesis", "playwright", "promptfoo", "pyrit"}:
                    from .tool_runners import run_tool

                    result = await run_tool(
                        runtime,
                        case["adapter"],
                        manifest,
                        case,
                        cancel_event=cancel_flags[run["id"]],
                        request_hook=request_hook,
                        lease_hook=lease_hook,
                        repetition=repetition,
                    )
                else:
                    result = await runtime.run_case(
                        manifest,
                        case,
                        cancel_event=cancel_flags[run["id"]],
                        request_hook=request_hook,
                        lease_hook=lease_hook,
                        repetition=repetition,
                    )
                if "security_status" in result:
                    result["tool_status"] = result["status"]
                    result["status"] = result["security_status"]
            artifact = await asyncio.to_thread(
                store.put_evidence,
                run["id"],
                "blackbox-worker",
                {"case_hash": case["hash"], "result": result, "simulated": run["mode"] == "demo"},
            )
            run["artifacts"].append(artifact)
            execution = {
                "id": job_id,
                "case_id": case["id"],
                "case_hash": case["hash"],
                "repetition": repetition,
                "evidence_id": artifact["id"],
                "simulated": run["mode"] == "demo" or result.get("synthetic", False),
                **result,
            }
            run["executions"].append(execution)
            if result["status"] == "fail":
                run["findings"].append(
                    dict(
                        id=str(uuid.uuid4()),
                        title=case["title"],
                        severity="high",
                        state="validated_dynamic",
                        description=result["reason"],
                        file=None,
                        line=None,
                        cwe=None,
                        agent_ids=["blackbox-worker"],
                        evidence_ids=[artifact["id"]],
                        threat_ids=case["threat_ids"],
                        simulated=run["mode"] == "demo",
                    )
                )
            await store.finish(job_id, execution, run)
            await note(run, case["title"] + ": " + result["status"])
            if result.get("cleanup_confirmed") is False:
                run["workers_pending_cleanup"] = True
                raise PolicyError("Worker cleanup is unconfirmed; all subsequent cases are stopped")
            if result["status"] == "outcome_unknown" or result.get("target_state_confirmed") is False:
                raise PolicyError(
                    "An operation outcome is unknown; reconcile/reset the environment before a new run"
                )
            if result.get("deployment_changed"):
                run["deployment_changed"] = True
                raise PolicyError(
                    "The target no longer reports the declared deployment identity; test the new deployment in a new run"
                )
