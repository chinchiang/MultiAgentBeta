"""Settle lost attempts using the durable job journal before reopening a run."""

from datetime import datetime

from .messages import zh


def interrupted(store, run, restarted):
    """Close what an attempt that ended unrecorded left: a controller restart, or a last save that never landed."""
    # A request the journal marks sent, with no recorded result, may have reached the target.
    settled = settle_sent_jobs(
        store,
        run,
        "The controller stopped after this request was sent; its outcome is unknown"
        if restarted
        else "The attempt ended without saving its final state after this request was sent; its outcome is unknown",
    )
    if run["status"] not in {"running", "cancelling"}:
        return
    run["status"] = "cancelling" if run.get("workers_pending_cleanup") else "incomplete"
    if restarted:
        run["error"] = (
            "Controller restarted after a request was sent; reset the target and continue in a new run"
            if settled
            else "Controller restarted; resume re-checks every gate against the stored run"
        )
    else:
        run["error"] = (
            "The attempt ended without saving its final state after a request was sent; reset the target and continue in a new run"
            if settled
            else "The attempt ended without saving its final state; resume re-checks every gate against the stored run"
        )
    run["error_zh"] = zh(run["error"])
    if run.get("attempt_started_at"):
        # The interrupted attempt was active until its last save at the latest.
        attempt = (
            datetime.fromisoformat(run["updated_at"])
            - datetime.fromisoformat(run["attempt_started_at"])
        ).total_seconds()
        run["active_seconds"] = run.get("active_seconds", 0) + max(0, attempt)
        run["attempt_started_at"] = None
    if run.get("reserved_tokens", 0) > 0:
        run["usage_unknown"] = True
        run["usage"]["tokens_known"] = False
        run["gaps"].append(
            "Controller restarted with an unresolved model reservation; further paid calls are blocked"
            if restarted
            else "The attempt ended without saving its final state while a model reservation was unresolved; further paid calls are blocked"
        )
    store.save(run)


def settle_sent_jobs(store, run, reason):
    """Record each sent job without a result as an outcome_unknown execution, so no export hides it."""
    recorded = {e["id"] for e in run.get("executions", [])}
    settled = 0
    for job in store.jobs(run["id"]):
        if job["status"] != "sent" or job["id"] in recorded:
            continue
        case = next(
            (
                c
                for c in run.get("cases", [])
                if isinstance(c, dict) and c.get("id") == job["case_id"]
            ),
            {},
        )
        execution = {
            "id": job["id"],
            "case_id": job["case_id"],
            "case_hash": job["payload"].get("case_hash"),
            "repetition": job["payload"].get("repetition"),
            "status": "outcome_unknown",
            "reason": reason,
            "evidence_id": None,
            "observations": [],
            "simulated": run.get("mode") == "demo",
        }
        run["executions"].append(execution)
        run["gaps"].append(
            f"{case.get('title') or job['case_id']}: a request was sent but its result was never recorded; reset the target before a new run"
        )
        store.finish_job(job["id"], execution, run)
        settled += 1
    return settled
