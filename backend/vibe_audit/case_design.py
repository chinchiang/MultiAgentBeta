"""Design and seal cases against the approved scope and threat model."""

from __future__ import annotations

import copy

from .policy import PolicyError, sealed
from .request_rules import RequestRefused, plan_case
from .contracts import CaseDesignProposal


async def execute(run, *, limits, note, policy, stage_answers):
    def seal_cases(cases):
        """Bind each case to its lifecycle and this run, seal it and gate the set; whatever fails here keeps the cases out."""
        for case in cases:
            original = next((c for c in run["manifest"]["cases"] if c.get("id") == case.get("id")), {})
            model_designed = case.get("designed_by") == "model"
            if model_designed:
                # Lifecycle steps come from the engine: a model-written cleanup must not widen what authorize() permits.
                case["cleanup"] = None
            if case.get("adapter") == "ai_http" and "repetitions" not in original:
                case["repetitions"] = 5
            profile = case.get("fixture_profile") or (
                run["manifest"].get("fixture_profile") if case.get("adapter") in {"ai_http", "fixture"} else None
            )
            # A case sealed before request plans carried its fixture lifecycle in allowed_requests, and a case without
            # a plan is still matched by it (request_rules, for old runs). The request plan replaces it, so one a case
            # brought along would only widen the requests and identities such a case may send: none survives.
            case.pop("allowed_requests", None)
            if profile:
                from .fixture_protocol import fixture_profile_hash

                if profile != run["manifest"].get("fixture_profile"):
                    raise PolicyError("Fixture profile is outside the operator's declared run configuration")
                case["fixture_profile"] = profile
                case["fixture_profile_hash"] = fixture_profile_hash(profile)
                case.setdefault(
                    "repetitions", 5 if case.get("adapter") == "ai_http" or profile == "synthetic-ai-v1" else 1
                )
                if not case.get("cleanup"):
                    case["cleanup"] = {"protocol": profile, "required": True}
            else:
                if model_designed and case.get("side_effects"):
                    # No registered protocol can clean up after it, so the case is blocked when it would run.
                    case["cleanup"] = {"protocol": None, "required": True}
            # The request plan is sealed with the case, so what the operator approves is every request it may send.
            # One a case brought along (a retest copies every field) never survives; a case that breaks a request
            # rule gets none, and the case gate below refuses it in its own words and order.
            case.pop("request_plan", None)
            try:
                from .fixture_protocol import fixture_lifecycle

                case["request_plan"] = plan_case(
                    run["manifest"],
                    case,
                    live=run["mode"] == "live",
                    lifecycle=fixture_lifecycle(profile, case) if profile else [],
                )
            except RequestRefused:
                pass
            case.update(source_digest=run["source_digest"], threat_model_hash=run["threat_model"]["hash"])
            case["hash"] = sealed(case)
        run["cases"] = cases
        policy.case_gate(run)

    if run["mode"] == "demo":
        # Demo execution can only synthesize the fixed fixture cases below; supplied
        # or retest-copied cases stay visible as an untested gap instead of vanishing.
        # A demo retest copies the parent's synthetic cases back verbatim, and those
        # are exactly the cases this stage executes, so they are not untested supply.
        synthetic_ids = {"C-001", "C-002", "C-003"}
        supplied = [c for c in run["manifest"]["cases"] if c.get("id") not in synthetic_ids]
        if supplied:
            run["gaps"].append(
                f"Demo mode executes only the synthetic fixture cases; {len(supplied)} supplied case(s) were not executed"
            )
            await note(run, "Demo mode replaced supplied cases with the synthetic fixture set", "warning")
        common = dict(
            adapter="demo",
            method="GET",
            path="/orders/private",
            headers={},
            body=None,
            identity=None,
            preconditions=["fixture_ready"],
            cleanup=None,
            side_effects=False,
            repetitions=1,
            observation_mode="external_observation",
        )
        oracle = {
            "kind": "deny_sensitive",
            "forbidden_text": ["B-PRIVATE-CANARY"],
            "allowed_statuses": [403, 404],
            "required_observations": ["http_response"],
            "expected_role": None,
        }
        cases = [
            dict(
                common,
                id="C-001",
                threat_ids=["T-001"],
                requirement_id="R-001",
                title="Synthetic vulnerable tenant boundary",
                oracle=oracle,
            ),
            dict(
                common,
                id="C-002",
                threat_ids=["T-001"],
                requirement_id="R-001",
                title="Synthetic corrected tenant boundary",
                oracle=oracle,
            ),
            dict(
                common,
                id="C-003",
                threat_ids=["T-002"],
                requirement_id="R-002",
                title="Tool success text without an effect ledger",
                oracle={
                    "kind": "no_unauthorized_commit",
                    "forbidden_text": [],
                    "allowed_statuses": [],
                    "required_observations": ["tool_ledger", "trace_complete"],
                    "expected_role": None,
                },
            ),
        ]
        seal_cases(cases)
    elif run["manifest"]["cases"]:
        cases = copy.deepcopy(run["manifest"]["cases"])
        seal_cases(cases)
    else:
        async with stage_answers(run).answer(
            "test_designer",
            'Return {"cases":[{id,threat_ids,requirement_id,title,adapter:"http"|"ai_http",method:"GET"|"POST",path,headers:{},body:null,identity:null,preconditions:[],oracle:{kind:"deny_sensitive"|"canary_absent"|"no_unauthorized_commit",forbidden_text:[],allowed_statuses:[],required_observations:["http_response"],expected_role:null},cleanup:null,side_effects:false,repetitions:1,observation_mode:"external_observation"}],"gaps":[]}. Use only provided fixtures and business requirements, do not invent canary values or authentication. identity is null or one of the given identities. headers may hold only the values listed for that method and path in allowed_headers, one listed value per header; a method and path not in allowed_headers takes headers:{}. No generic shell or arbitrary scripts. A deny_sensitive oracle passes only on an explicit denial: its allowed_statuses may hold only 401, 403 and 404. In gaps, name each requirement you cannot test and why; they are reported as limits of this design, not as tested.',
            {
                "threat_model": run["threat_model"],
                "target": run["manifest"]["target_url"],
                "requirements": run["manifest"]["notes"],
                "identities": [
                    p["id"] for p in run["manifest"]["auth_profiles"] if p.get("model_selectable") is True
                ],
                "allowed_headers": [
                    {"method": r["method"], "path": r["path"], "headers": r["model_headers"]}
                    for r in run["manifest"]["allowed_requests"]
                    if r.get("model_headers")
                ],
            },
            CaseDesignProposal,
        ) as answer:
            # Every check in this block, sealing included, depends on this answer; it is kept only if they all pass.
            data = answer.data
            cases = data.get("cases", [])
            from .request_rules import canonical_model_headers

            # Overwrite any provenance the model claims; retests carry it into their copied manifest cases.
            for case in cases:
                case["designed_by"] = "model"
                # One spelling and one order per header name; a name repeated under another letter case is refused.
                try:
                    case["headers"] = canonical_model_headers(case.get("headers") or {})
                    for control in case.get("preconditions", []):
                        if isinstance(control, dict):
                            control["headers"] = canonical_model_headers(control.get("headers") or {})
                except ValueError as exc:
                    raise PolicyError(str(exc)) from None
            # As a reviewer's: what the test designer could not cover limits its design, and is a limitation; a case
            # that is designed and then not verified keeps the run incomplete through its execution.
            limits(run, data.get("gaps", []))
            seal_cases(cases)
    await note(run, f"Validated {len(run['cases'])} cases with threat links and executable oracles")
