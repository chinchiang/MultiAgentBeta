"""Classify attempt outcomes and run mandatory cleanup even after cancellation."""

from __future__ import annotations

import asyncio

from .workflow import CaseApprovalRequired
from .catalog import CatalogError
from .diagnostics import note_failure
from .messages import zh
from .policy import PolicyError, elapsed_seconds
from .store import to_the_end


async def run_attempt(run, *, close_out_attempt, failure_outcome, finalize_completion, event, started, execute):
    try:
        # Inside the try now: a direct cancel from here on is caught below and settles the attempt cleanly.
        started.add(asyncio.current_task())
        await execute(run)
        await finalize_completion(run)
    except CaseApprovalRequired as pending:
        run["status"] = "awaiting_approval"
        event(
            run,
            f"{len(pending.args[0])} model-designed case(s) wait for operator approval; no request was sent",
            "warning",
            closing=True,
        )
    except asyncio.CancelledError:
        run["status"] = "cancelling" if run.get("workers_pending_cleanup") else "cancelled"
        event(
            run,
            "Worker cleanup still pending"
            if run.get("workers_pending_cleanup")
            else "Bounded workers returned; run cancelled",
            "warning",
            closing=True,
        )
    except Exception as exc:
        status, error = failure_outcome(run, exc)
        run["status"] = status
        # error is None only for a cancellation that reached here as an ordinary exception: no failure note, and
        # no error text to surface. Otherwise the fixed local text is diagnosable and embeds no sensitive data.
        if error is None:
            event(
                run,
                "Workflow returned after cancellation; no further capabilities remain",
                "warning",
                closing=True,
            )
            return
        note_failure(f"run {run['id']} stage {run.get('stage')}", exc)
        run["error"] = error
        run["error_zh"] = zh(error)
        event(run, run["error"], "error", closing=True)
    finally:
        stopped = await close_out_attempt(run)
        if stopped is not None:
            raise stopped


async def finalize_completion(run, *, completion_status, cancel_flags, event, record_retest):
    """After the graph: write a retest's outcome back to its parent, honour a cancel that arrived meanwhile, and
    set the completed/incomplete status with the closing event."""
    run["stage"] = "complete"
    # Before the status, so a write-back gap it records counts against completion.
    try:
        await asyncio.to_thread(record_retest, run)
    except Exception as exc:
        # The retest itself finished; only the write-back to its parent did not.
        run["gaps"].append(
            f"This retest's outcome could not be written back to the parent assessment ({type(exc).__name__})"
        )
    # A cancel that came while the write-back ran in its thread still ends the attempt as cancelled.
    if cancel_flags[run["id"]].is_set():
        raise asyncio.CancelledError()
    run["status"] = completion_status(run)
    event(run, "Workflow finished. Completion is not a guarantee of security.", closing=True)


def completion_status(run):
    """completed only when nothing is left unsettled: no execution is inconclusive, blocked, in error or of an
    unknown outcome, and there are no gaps."""
    unsettled = any(
        e["status"] in {"inconclusive", "blocked", "execution_error", "outcome_unknown"} for e in run["executions"]
    )
    return "incomplete" if unsettled or run["gaps"] else "completed"


def failure_outcome(run, exc, *, cancel_flags):
    """(status, error_text) for a failed attempt. error_text is None when the failure is a cancellation that
    reached here as an ordinary exception (the cancel flag is set): it carries no error and takes no failure note.
    Exception bodies from providers or targets can embed sensitive data, so only fixed local text is surfaced;
    policy and catalog messages are fixed local text and stay diagnosable, and so is ProviderError wording."""
    pending = run.get("workers_pending_cleanup")
    if cancel_flags[run["id"]].is_set():
        return ("cancelling" if pending else "cancelled"), None
    from .providers import ProviderError

    status = "cancelling" if pending else "blocked" if isinstance(exc, PolicyError) else "failed"
    error = (
        str(exc)
        if isinstance(exc, (PolicyError, CatalogError))
        else f"Model call failed ({exc.code}): {exc}"
        if isinstance(exc, ProviderError)
        else f"{type(exc).__name__}: operation failed; no successful verification claimed"
    )
    return status, error


async def close_out_attempt(run, *, discard_staging_copy, policy, save_final, settle_sent_jobs):
    """The attempt's closeout, run whatever ended it: revoke capabilities, drop the staged secret copy, settle any
    sent jobs, and take the last save. Each closing step runs even when the one before it failed, and runs to its
    end even when the attempt is cancelled again meanwhile (a closing loop cancels every task). Returns that held
    cancellation for _run to re-raise once the last save has been tried, so the final state is never lost."""
    policy.revoke(run["id"])
    # Whatever ended the attempt, its copy of the repository's secret files goes; a resume restages.
    done, stopped = await to_the_end(discard_staging_copy, run)
    if done.exception() is not None:
        note_failure(f"run {run['id']} staging cleanup", done.exception())
    done, again = await to_the_end(
        settle_sent_jobs,
        run,
        "The workflow stopped before this request's result was recorded; its outcome is unknown",
    )
    stopped = stopped or again
    settled = done.exception() is None
    if not settled:
        # The journal still marks them sent: the last save settles them first, or else flush_unsaved, the next
        # recover or a restart does.
        note_failure(f"run {run['id']} settling sent jobs", done.exception())
    run["active_seconds"] = elapsed_seconds(run)
    run["attempt_started_at"] = None
    await save_final(run, settle=not settled, stopping=stopped is not None)
    return stopped
