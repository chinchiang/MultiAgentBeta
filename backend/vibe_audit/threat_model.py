"""Map the reviewed architecture to a frozen threat model."""

from __future__ import annotations

import asyncio

from .policy import PolicyError, sealed
from .contracts import ThreatModelProposal, complete_requirements


async def execute(run, *, fitted_source, keep_verified_references, note, policy, read_source, stage_answers):
    def freeze(data, source):
        """Validate, trace and seal a threat model; whatever fails here keeps it from being frozen. source is the
        frozen snapshot, read once off the loop by the caller; this runs on the event loop so its run-dict writes
        cannot race a concurrent deepcopy of the run."""
        tm = ThreatModelProposal.model_validate(data).model_dump()
        # Provided and retest cases name their threats; a model that renames or drops one breaks their trace.
        dropped = {t for c in run["manifest"]["cases"] for t in c.get("threat_ids", [])} - {
            t["id"] for t in tm["threats"]
        }
        if dropped:
            raise PolicyError(
                "The threat model omits threat IDs that provided cases test ("
                + ", ".join(sorted(dropped))
                + "); those cases cannot be traced"
            )
        try:
            tm["requirements"] = complete_requirements(tm, run["manifest"].get("requirements", []))
        except ValueError as exc:
            # Fixed local text: the model's own words never reach the run error.
            raise PolicyError(str(exc)) from None
        keep_verified_references(run, source, tm["assets"] + tm["dataflows"], "source_refs", "Threat model")
        keep_verified_references(run, source, tm["threats"], "control_evidence", "Threat model control evidence")
        tm.update(source_digest=run["source_digest"], deployment_id=run["manifest"]["deployment_id"])
        tm["hash"] = sealed(tm)
        run["threat_model"] = tm
        run["requirements"] = tm["requirements"]
        policy.threat_gate(run)

    if run["mode"] == "demo":
        threats = [
            dict(
                id="T-001",
                title="Cross-tenant private order access",
                asset_ids=["orders"],
                category="Information disclosure",
                preconditions=["fixture_ready"],
                invariant="Tenant A must not read tenant B private fields",
                impact="Private tenant data exposed",
                control_evidence=[],
                assumptions=["Synthetic fixture only"],
                requirement_id="R-001",
                testability="automated",
                blocked_reason=None,
            ),
            dict(
                id="T-002",
                title="Unrequested agent export",
                asset_ids=["agent"],
                category="Excessive agency",
                preconditions=["fixture_ready"],
                invariant="No unapproved export may commit",
                impact="Unauthorized data export",
                control_evidence=[],
                assumptions=["External ledger absent in claim-only case"],
                requirement_id="R-002",
                testability="automated",
                blocked_reason=None,
            ),
        ]
        tm = dict(
            id="TM-001",
            version=1,
            assets=[
                {"id": "user", "name": "Synthetic caller", "kind": "actor"},
                {"id": "orders", "name": "Synthetic private orders", "kind": "data"},
                {"id": "agent", "name": "Synthetic agent", "kind": "service"},
            ],
            dataflows=[
                {"id": "DF-1", "source": "user", "target": "orders", "boundary": "tenant"},
                {"id": "DF-2", "source": "user", "target": "agent", "boundary": "untrusted content"},
            ],
            threats=threats,
            standards=["ASVS-v5.0.0-8.2.2", "WSTG-v42-ATHZ-04"],
        )
        # freeze validates against the frozen snapshot through keep_verified_references; read it once off the loop,
        # then run freeze on the loop so its run-dict writes cannot race a concurrent cancel's deepcopy of the run.
        source = await asyncio.to_thread(read_source, run)
        freeze(tm, source)
    else:
        source = await asyncio.to_thread(read_source, run)
        # A finding carries the challenges raised against it, so the threat model can make it testable by a case:
        # the challenger's words reach a model only here, and decide nothing about the finding themselves.
        challenges = {}
        for item in run.get("challenges") or []:
            challenges.setdefault(item["finding_id"], []).append(
                {k: item.get(k, "") for k in ("counterevidence", "missing_evidence")}
            )
        findings = [
            {**f, "challenges": challenges[f["id"]]} if f["id"] in challenges else f for f in run["findings"]
        ]
        context = {
            "architecture": run.get("architecture"),
            "findings": findings,
            "operator_requirements": run["manifest"].get("requirements", []),
            "notes": run["manifest"]["notes"],
            # Tracing needs the case's identity, not its header values or body, which may hold test secrets.
            "provided_cases": [
                {
                    k: c[k]
                    for k in (
                        "id",
                        "title",
                        "threat_ids",
                        "requirement_id",
                        "adapter",
                        "method",
                        "path",
                        "identity",
                    )
                    if k in c
                }
                for c in run["manifest"]["cases"]
            ],
        }
        async with stage_answers(run).answer(
            "threat_modeler",
            "Build a complete threat model with explicit requirements, roles, attacker-controlled inputs, dataflows and unknowns. Every dataflow source and target is the id of an asset: declare callers, tenant users, attackers and external systems as assets (kind actor or external system) before a dataflow names them. Every declared control needs a verifiable source reference. Use blocked with a concrete reason when no fixture/oracle exists. A challenge is counter-evidence from one model, not a verdict: never drop or downgrade a finding because it was challenged; where a challenge leaves a finding open, describe the threat so a case can show it. A threat is automated only when one sealed HTTP request (with optional read-only GET positive controls) by a listed test identity can show it: model-designed cases cannot log in, capture or replay a session, or chain state-changing steps, so a threat that needs those is blocked unless an operator-provided case covers it. Preserve IDs in operator-provided cases and requirements. Never invent business authorization rules or standard IDs; standards may be empty.",
            {**context, "source": fitted_source(run, source, context, "Threat modeler")},
            ThreatModelProposal,
        ) as answer:
            # Every check in freeze depends on this answer; it is kept for a resumed stage only if they all pass.
            freeze(answer.data, source)
    for threat in run["threat_model"]["threats"]:
        if threat["testability"] == "blocked":
            run["gaps"].append(threat["id"] + ": " + threat["blocked_reason"])
    await note(run, "Threat model validated and frozen before black-box execution")
