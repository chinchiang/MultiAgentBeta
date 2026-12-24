"""Settle lost attempts using the durable job journal before reopening a run."""

from datetime import datetime

from .diagnostics import note_failure
from .messages import zh
from .store import RunConflict

LOST_RESULT = "The workflow stopped before this request's result was recorded; its outcome is unknown"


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


def recover(store, run_id, *, unsaved, busy):
    """Before acting on a run no attempt in this controller holds, settle what a lost last save left behind.

    A run whose start is being prepared is held too: it is stored as running before its attempt is registered.
    Only that start's own preparation recovers it.

    A finished attempt whose final save failed is saved now. Without that state (the store says running or
    cancelling, yet nothing runs it) the stored run is closed as a restart would close it. A job still marked sent
    is settled whatever the run's status: with no attempt holding it, its result will never be recorded. Raises
    while the store is still unreachable, so the action fails instead of acting on the stale row.

    Held under the store's own lock: reconcile recovers from a worker thread that already holds it, and a second
    lock taken in the other order on the event loop would deadlock the console."""
    with store.lock:
        if busy():
            return
        if run_id in unsaved and flush_unsaved(store, unsaved, run_id):
            return
        run = store.get(run_id)
        # A cancelling run still waiting for worker cleanup is not lost: only an operator reconcile ends it.
        if (
            run["status"] == "running"
            or run["status"] == "cancelling"
            and not run.get("workers_pending_cleanup")
        ):
            store.claim_controller()
            interrupted(store, run, restarted=False)
        else:
            settle_sent_jobs(store, run, LOST_RESULT)


def flush_unsaved(store, unsaved, run_id=None):
    """Save the final state of finished attempts whose last save failed: run_id's, raising if it still cannot, or
    every one, logging each that cannot (at shutdown). The requests their closing could not settle are settled
    first: a request sent without a recorded result must reach the exports.

    A final state another save has overtaken (RunConflict) can never be saved: it is dropped, and the stored run
    is then closed as an interrupted attempt would be. Returns whether run_id's final state was saved."""
    with store.lock:
        for key in [run_id] if run_id is not None else list(unsaved):
            pending = unsaved.get(key)
            if pending is None:
                continue
            try:
                settle_sent_jobs(store, pending, LOST_RESULT)
                store.save(pending)
            except RunConflict as exc:
                note_failure(f"run {key} unsaved final state overtaken", exc)
                unsaved.pop(key, None)
                if run_id is not None:
                    return False
                continue
            except Exception as exc:
                if run_id is not None:
                    raise
                note_failure(f"run {key} unsaved final state", exc)
                continue
            unsaved.pop(key, None)
        return True
