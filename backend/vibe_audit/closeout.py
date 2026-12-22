"""Finish an attempt and record a linked retest without overwriting newer decisions."""
import asyncio

from .diagnostics import note_failure
from .domain import now
from .reporting import decisive_retest
from .store import RunConflict, to_the_end

# A retest's write-back to its parent reads the parent again this many times when a save overtakes its copy.
RETEST_WRITE_BACK_TRIES = 3


async def save_final(run, *, persist, settle_sent_jobs, unsaved, delays, settle=False, stopping=False):
    """The attempt's last save, retried through a short store outage. When every try fails, the final state stays
    in memory for recover(): the stored row still says running, and acting on it alone would lose this state.
    With settle, each try first settles the sent jobs the closing could not, so a run saved as finished does not
    hide a request whose result was not recorded; a settle that fails does not hold back the save, and the next
    recover() settles what is left. Each try runs in a thread: against an unreachable database one waits out the
    connect timeout, and the console must keep serving meanwhile. stopping (the attempt was cancelled while it
    closed) makes it one try, without waiting out the retries.

    Cancelled before the state is stored, it keeps the state in unsaved as when every try fails, and raises the
    cancellation; a final state another save overtook (RunConflict) is never kept, cancelled or not."""
    known=run.get("version")
    try:
        stopped=await _final_tries(run, persist, settle_sent_jobs, unsaved, delays, settle, stopping)
    except asyncio.CancelledError as exc:
        # A save that landed first has moved the copy's version on; one that was overtaken can never be stored.
        if run.get("version")==known and not isinstance(exc.__cause__,RunConflict):
            unsaved[run["id"]]=run
        raise
    if stopped is not None:
        raise stopped

async def _final_tries(run, persist, settle_sent_jobs, unsaved, delays, settle, stopping):
    """save_final's tries; returns a cancellation that came while a settle ran in its thread, held until the save
    after it has been tried."""
    stopped=None
    for delay in (*delays,None):
        if settle:
            # To its end, a cancellation meanwhile included: the settling writes this copy, and nothing else may
            # until it is done.
            done,again=await to_the_end(settle_sent_jobs,run,"The workflow stopped before this request's result was recorded; its outcome is unknown")
            stopped=stopped or again
            if done.exception() is None:
                settle=False
            else:
                note_failure(f"run {run['id']} settling sent jobs",done.exception())
        try:
            await persist(run)
            return stopped
        except RunConflict as exc:
            # Another save overtook this attempt's copy: no retry can store it. The stored run is closed as an
            # interrupted attempt by the next recover, instead of every action on it failing with 409.
            note_failure(f"run {run['id']} final save overtaken",exc)
            return stopped
        except Exception as exc:
            if delay is None or stopping or stopped is not None:
                note_failure(f"run {run['id']} final save",exc)
                unsaved[run["id"]]=run
                return stopped
        await asyncio.sleep(delay)
    # Unreachable: the last try returns whatever happens; kept so the loop can never fall through silently.
    return stopped


def record_retest(run, *, store, busy):
    """Write a finished retest's outcome onto each parent finding it re-checked.

    Only the cases testing a finding's threats count. A finding the parent observed failing is resolved
    only when every such case ran and passed; anything less stays on the record without changing its state."""
    parent_id=run["manifest"].get("parent_run_id")
    if not parent_id or not run["manifest"].get("parent_finding_ids"):
        return
    # An operator's decision on the parent may be saved between this read and this save: the save then refuses the
    # stale copy (RunConflict), and the outcome is applied again to the parent as that decision left it. A start of
    # the parent may be what overtook it, so whether the parent runs is asked again before each try.
    for attempt in range(RETEST_WRITE_BACK_TRIES):
        parent=None if busy(parent_id) else store.get(parent_id)
        if parent is None or parent["status"] in {"running","cancelling"}:
            run["gaps"].append("The parent assessment was running, so this retest's outcome was not written back to it")
            return
        try:
            return _record_retest(run, parent, store.save)
        except RunConflict:
            if attempt==RETEST_WRITE_BACK_TRIES-1:
                raise

def _record_retest(run, parent, save):
    cases={c["id"]:c for c in run.get("cases",[]) if isinstance(c,dict)}
    changed=[]
    for finding in parent["findings"]:
        if finding["id"] not in run["manifest"]["parent_finding_ids"]:
            continue
        threats=set(finding.get("threat_ids") or [])
        relevant=[c["id"] for c in cases.values() if threats & set(c.get("threat_ids",[]))]
        statuses={case_id:[e["status"] for e in run["executions"] if e.get("case_id")==case_id] for case_id in relevant}
        seen=[status for values in statuses.values() for status in values]
        outcome=("untraced" if not relevant else "fail" if "fail" in seen
                 else "pass" if all(values and set(values)=={"pass"} for values in statuses.values()) else "inconclusive")
        # A resumed retest finishes again: its entry is replaced, not repeated.
        finding["retests"]=[r for r in finding.get("retests",[]) if r.get("run_id")!=run["id"]]
        entry={"run_id":run["id"],"outcome":outcome,"at":now(),"simulated":run["mode"]=="demo"}
        # A model picks its oracle's canary and positive control; its pass resolves nothing until the operator
        # confirmed that oracle when approving the cases. The pass stays on record, naming the cases left unconfirmed.
        checked=set((run.get("case_approval") or {}).get("oracle_checked") or [])
        unconfirmed=sorted(i for i in relevant if cases[i].get("designed_by")=="model" and i not in checked)
        if outcome=="pass" and unconfirmed:
            entry["unconfirmed_oracles"]=unconfirmed
        finding["retests"].append(entry)
        # The latest decisive retest decides: a violation observed again undoes an earlier resolution.
        latest=next((r["outcome"] for r in reversed(finding["retests"]) if decisive_retest(r)),None)
        if latest=="pass" and finding["state"]=="validated_dynamic":
            finding["state"]="resolved_in_retest"
        elif latest=="fail" and finding["state"]=="resolved_in_retest":
            finding["state"]="validated_dynamic"
        changed.append(finding["id"])
    if changed:
        parent["events"].append(dict(seq=len(parent["events"])+1,at=now(),stage=parent["stage"],message=f"Linked retest {run['id']} recorded its outcome for {len(changed)} finding(s)",level="info",agent_id=None))
        save(parent)
