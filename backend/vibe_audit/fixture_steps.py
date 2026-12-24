"""Request sequences shared by the fixture lifecycle and tool controls."""

import copy
import hashlib

from .request_rules import RequestRefused, match_request


def step(
    id,
    method,
    path,
    *,
    identity=None,
    body=None,
    expected_status=None,
    required_text=(),
    headers=None,
    **extra,
):
    return {
        "id": id,
        "method": method,
        "path": path,
        "identity": identity,
        "body": body,
        "headers": headers or {},
        "expected_status": expected_status,
        "required_text": list(required_text),
        **extra,
    }


async def sequence(
    runtime,
    manifest,
    case,
    steps,
    *,
    cancel_event,
    request_hook,
    lease_hook,
    repetition,
    task_stage="execution",
):
    # Every step is one of the case's request plan, before the first of them is sent.
    try:
        for step in steps:
            match_request(manifest, case, step)
    except RequestRefused:
        raise ValueError(
            "Fixture lifecycle request was not sealed into case scope"
        ) from None
    spec = {
        "operation": "request_sequence",
        "tool_id": "request_sequence",
        "phase": "blackbox",
        "cases": [case],
        "requests": steps,
        "timeout_seconds": min(60, manifest.get("budget", {}).get("max_seconds", 60)),
        "max_output_bytes": 262144,
        "max_requests": len(steps),
        "task_stage": task_stage,
    }
    return await runtime.execute_tool(
        spec,
        manifest=manifest,
        cancel_event=cancel_event,
        request_hook=request_hook,
        lease_hook=lease_hook,
        repetition=repetition,
    )


def completed(result):
    return (
        result.get("status") == "completed" and result.get("cleanup_confirmed") is True
    )


def row_ok(row, status, text=()):
    return (
        row.get("complete") is True
        and row.get("status_code") == status
        and isinstance(row.get("body"), str)
        and all(value in row["body"] for value in text)
    )


def ordinary_steps(case):
    controls = []
    for control in case.get("preconditions", []):
        if not isinstance(control, dict):
            continue
        if (
            control.get("method", "GET") != "GET"
            or type(control.get("expected_status")) is not int
            or not 200 <= control["expected_status"] < 300
            or not control.get("required_text")
        ):
            raise ValueError(
                "Positive fixture controls require an explicit successful GET and marker"
            )
        controls.append(
            step(
                "control:" + control["name"],
                "GET",
                control["path"],
                identity=control.get("identity"),
                expected_status=control["expected_status"],
                required_text=control["required_text"],
                headers=control.get("headers"),
            )
        )
    return controls + [
        step(
            "case",
            case.get("method", "GET"),
            case["path"],
            identity=case.get("identity"),
            body=case.get("body"),
            headers=case.get("headers"),
        )
    ]


def case_observations(case, result, repetition):
    if "fixture_observations" in result:
        return copy.deepcopy(result["fixture_observations"])
    rows = result.get("observations", [])
    out = []
    for row in rows:
        common = {
            "case_id": case["id"],
            "repetition": repetition,
            "provenance": "fixture.local",
            "synthetic": True,
        }
        if row.get("id", "").startswith("control:"):
            name = row["id"][8:]
            control = next(
                (
                    p
                    for p in case.get("preconditions", [])
                    if isinstance(p, dict) and p.get("name") == name
                ),
                None,
            )
            if control and row_ok(
                row, control["expected_status"], control["required_text"]
            ):
                out.append(
                    {
                        **common,
                        "kind": "precondition",
                        "name": name,
                        "value": True,
                        "matched_text_sha256": [
                            hashlib.sha256(text.encode()).hexdigest()
                            for text in control["required_text"]
                        ],
                    }
                )
        elif row.get("id") == "case":
            out.append(
                {
                    **common,
                    "kind": "http_response",
                    "status_code": row.get("status_code"),
                    "body": row.get("body", ""),
                    "complete": row.get("complete") is True,
                }
            )
    return out
