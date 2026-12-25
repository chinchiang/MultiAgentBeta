from __future__ import annotations

import asyncio
import copy
import re
import threading
import uuid
from datetime import datetime, timedelta, UTC
from functools import partial
from typing import Any

from . import (
    adjudication, blackbox, case_design, closeout, interruption, lifecycle,
    preflight, report_stage, threat_model, whitebox, workflow,
)
from .workflow import CaseApprovalRequired as CaseApprovalRequired
from .workflow import STAGES as STAGES
from .diagnostics import note_failure
from .domain import RunInput, digest, new_run, now
from .policy import Policy, PolicyError, elapsed_seconds
from .reporting import (
    REPORT_LANGUAGES as REPORT_LANGUAGES,
    SARIF_LEVELS as SARIF_LEVELS,
    report_markdown as report_markdown,
    report_sarif as report_sarif,
    sarif_text as sarif_text,
)
from .store import Store
from .contracts import partition_source_references

# Waits between tries of an attempt's last save: a database restart or failover is usually over within seconds.
FINAL_SAVE_RETRY_SECONDS = (0.5, 1, 2, 4)


class Engine:
    def __init__(self, store: Store, database_url: str | None = None, model_port=None, run_retention_days: int = 0):
        from .providers import LiteLLMPort
        self.store=store
        # The seam to the model providers: one request per send. Tests give a fake port; production sends through LiteLLM.
        self.model_port=model_port or LiteLLMPort()
        self.database_url=database_url
        # The app sets the workbench's own origins; a live target must not be the console itself.
        self.console_origins: set[str]=set()
        self.policy=Policy()
        self.tasks: dict[str,asyncio.Task]={}
        # Callbacks told the id of a run whose attempt has ended (watch); an attempt can end without a save that
        # tells the store's watchers, when its last save is still waiting for the database.
        self.watchers: list=[]
        self.watch_lock=threading.Lock()
        # Attempt tasks that have entered _run's try: only these are cancelled directly, so a cancel that races a
        # not-yet-started task falls back to the flag (caught at the first check_active) instead of killing it pre-try.
        self.started: set[asyncio.Task]=set()
        self.cancel_flags: dict[str,asyncio.Event]={}
        self.runs: dict[str,dict]={}
        self.locks: dict[str,asyncio.Lock]={}
        self.runtimes: dict[str,Any]={}
        self.runtime_configs: dict[str,dict]={}
        # Finished attempts whose last save failed: their final state, kept until a save succeeds.
        self.unsaved: dict[str,dict]={}
        # Runs whose start is being prepared in a thread: stored as running, not yet registered on the loop.
        self.starting: set[str]=set()
        # Recovery rewrites every running run and deletes staged copies: only the one controller of this data may do it.
        store.claim_controller()
        # Off unless the operator set a retention window: completed runs past it go before recovery lists and
        # rewrites what is left. Their lease journals go once a runtime opens their lease database (forget_leases).
        self.pruned: set[str]=set()
        self.pruned_for: dict[str,set[str]]={}
        if run_retention_days > 0:
            self.pruned.update(store.prune_runs((datetime.now(UTC)-timedelta(days=run_retention_days)).isoformat()))
        for run in store.list():
            self.interrupted(run,restarted=True)
        self.sweep_staging()

    def interrupted(self, run, restarted):
        interruption.interrupted(self.store, run, restarted)

    def recover(self,run_id,starting=False):
        interruption.recover(self.store, run_id, unsaved=self.unsaved,
                             busy=lambda: self.executing(run_id) or (run_id in self.starting and not starting))

    def flush_unsaved(self,run_id=None):
        return interruption.flush_unsaved(self.store, self.unsaved, run_id)

    def discard_staging_copy(self,run):
        staging=run.get("staging")
        if not staging or staging.get("discarded") is True:
            return
        from .staging import discard_staging
        try:
            staging["discarded"]=discard_staging(staging,self.store.root/"scanner-inputs")
        except ValueError:
            staging["discarded"]=False
        if not staging["discarded"]:
            self.event(run,"Scanner staging copy could not be removed: "+staging["path"],"warning")

    def sweep_staging(self):
        """No attempt runs at startup, so every staged copy left on disk is an orphan holding secret files."""
        from .staging import remove_private_tree
        for run in self.store.list():
            if run.get("staging") and run["staging"].get("discarded") is not True:
                self.discard_staging_copy(run)
                self.store.save(run)
        root=self.store.root/"scanner-inputs"
        if root.is_dir():
            for entry in root.iterdir():
                if re.fullmatch(r"[0-9a-f]{32}",entry.name) and entry.is_dir() and not entry.is_symlink():
                    remove_private_tree(entry)

    def settle_sent_jobs(self, run, reason):
        return interruption.settle_sent_jobs(self.store, run, reason)

    def create(self, data: RunInput):
        if data.parent_run_id:
            parent=self.store.get(data.parent_run_id)
            if parent["status"] in {"created","running","cancelling"}:
                raise PolicyError("Finish or stop the original assessment before creating a retest")
            if not set(data.parent_finding_ids)<={f["id"] for f in parent["findings"]}:
                raise PolicyError("Retest references a finding outside the parent run")
        run=new_run(str(uuid.uuid4()),data)
        run["tool_results"]=[]
        run["prompt_versions"]={p["id"]:p.get("prompt_version","v2") for p in run["manifest"]["models"]}
        self.store.save(run)
        return run

    def event(self,run,message,level="info",agent_id=None,closing=False):
        """Record an event and save the run: for threads and synchronous code. On the event loop, await note()."""
        run["events"].append(dict(seq=len(run["events"])+1,at=now(),stage=run["stage"],message=message,level=level,agent_id=agent_id))
        # How an attempt ended is decided before its closing event, and the last save (save_final) stores both, in a
        # thread and with retries: saving it here would block the event loop, and a store outage here would turn a
        # finished attempt into a failed one.
        if not closing:
            self.store.save(run)

    async def note(self,run,message,level="info",agent_id=None):
        """Record an event and save the run from the event loop: the database work runs in a thread."""
        run["events"].append(dict(seq=len(run["events"])+1,at=now(),stage=run["stage"],message=message,level=level,agent_id=agent_id))
        await self.store.persist(run)

    def start(self, run_id: str, resume=False):
        """Start or resume an attempt in one call, on the event loop; the API does the database work of it in a thread
        (prepare_start), then launches it here."""
        return self.launch(self.prepare_start(run_id,resume))

    def prepare_start(self, run_id: str, resume=False):
        """Every check and the save of an attempt's start; database work only, so it runs in a thread. Two starts that
        race both read the run, and the second save is refused (RunConflict) or finds it running."""
        if self.executing(run_id):
            raise PolicyError("Run is already executing")
        self.recover(run_id,starting=True)
        run=self.store.get(run_id)
        if not resume and run["status"]!="created":
            raise PolicyError("Use resume for an interrupted run or create a new run")
        if resume and run["status"] not in {"incomplete","cancelled","blocked","failed","awaiting_approval"}:
            raise PolicyError("Run cannot be resumed in its current state")
        unfinished=[j for j in self.store.jobs(run_id) if j["status"]=="sent"]
        if unfinished or run.get("workers_pending_cleanup") or any(e.get("status")=="outcome_unknown" or e.get("target_state_confirmed") is False for e in run.get("executions",[])):
            raise PolicyError("outcome_unknown: a request's effect on the target is unknown; reset the environment and create a new run")
        self.policy.assert_manifest(run)
        if run.get("usage_unknown"):
            raise PolicyError("Previous provider usage is unknown; this run cannot make further calls")
        if run.get("deployment_changed"):
            raise PolicyError("The target's deployment identity changed during this run; test it in a new run")
        run["status"]="running"
        run["error"]=None
        run["error_zh"]=None
        run["started_at"]=run.get("started_at") or now()
        run["attempt_started_at"]=now()
        # The attempt is registered only once its start is stored: a save that fails leaves the run as it was, with
        # no cancel flag or in-memory copy that a later cancel would take for a live attempt.
        self.event(run,"Resuming journaled workflow" if resume else "Starting evidence-gated workflow")
        return run

    async def begin(self, prepare, run_id, *args):
        """Prepare a start in a thread (prepare_start or prepare_approved), then launch it here on the event loop.

        Between the two the run is stored as running with no attempt registered yet; it is marked starting meanwhile,
        so a recover on another request leaves it alone and a second start or a cancel is refused."""
        if self.executing(run_id) or run_id in self.starting:
            raise PolicyError("Run is already executing")
        self.starting.add(run_id)
        try:
            return self.launch(await asyncio.to_thread(prepare,run_id,*args))
        finally:
            self.starting.discard(run_id)

    def launch(self, run):
        """Register a started attempt and run it; on the event loop, after prepare_start has stored its start."""
        run_id=run["id"]
        if self.executing(run_id):
            raise PolicyError("Run is already executing")
        cancel_flag=asyncio.Event()
        lock=asyncio.Lock()
        self.cancel_flags[run_id]=cancel_flag
        self.locks[run_id]=lock
        self.runs[run_id]=run
        task=asyncio.create_task(self._run(run))
        self.tasks[run_id]=task
        forget=partial(self.forget_attempt,run_id,task,cancel_flag,lock,run)
        def ended(_finished):
            forget()
            self._tell(run_id)
        task.add_done_callback(ended)
        return copy.deepcopy(run)

    def watch(self,callback):
        """Have callback(run_id) called on the event loop once an attempt of that run has ended and no longer counts as
        executing, and return the function that stops it. An error it raises is logged, never raised."""
        with self.watch_lock:
            self.watchers.append(callback)
        def unwatch():
            with self.watch_lock:
                if callback in self.watchers:
                    self.watchers.remove(callback)
        return unwatch

    def _tell(self,run_id):
        with self.watch_lock:
            watchers=list(self.watchers)
        for callback in watchers:
            try:
                callback(run_id)
            except Exception as exc:
                note_failure("engine watcher",exc)

    def forget_attempt(self,run_id,task,cancel_flag,lock,run):
        # A finished attempt's engine state must not accumulate across runs, but a newer
        # attempt may already have replaced it: drop only this attempt's own objects.
        if self.tasks.get(run_id) is task:
            del self.tasks[run_id]
        self.started.discard(task)
        if self.cancel_flags.get(run_id) is cancel_flag:
            del self.cancel_flags[run_id]
        if self.locks.get(run_id) is lock:
            del self.locks[run_id]
        if self.runs.get(run_id) is run:
            del self.runs[run_id]
            # What the store keeps for the run's saves is read again if the run is saved later.
            self.store.forget(run_id)

    def cancel(self,run_id):
        """Cancel in one call; the API cancels a live attempt on the event loop (cancel_attempt) and a stored run in a
        thread (cancel_stored)."""
        self.recover(run_id)
        if not self.executing(run_id):
            return self.cancel_stored(run_id)
        run=self.runs[run_id]
        if self.revoke_attempt(run):
            self.event(run,"Execution capabilities revoked; waiting for bounded in-flight operations","warning")
        return copy.deepcopy(run)

    async def stop(self,run_id):
        """Cancel from the event loop: a live attempt on the loop, a stored run in a thread."""
        if run_id in self.starting:
            raise PolicyError("The run is starting; cancel it again once it is running")
        await asyncio.to_thread(self.recover,run_id)
        if not self.executing(run_id):
            stopped=await asyncio.to_thread(self.cancel_stored,run_id)
            if stopped is not None:
                return stopped
            # An attempt started while the thread read the run; it may also have finished since.
            if not self.executing(run_id):
                return await asyncio.to_thread(self.store.get,run_id)
        return await self.cancel_attempt(run_id)

    async def cancel_attempt(self,run_id):
        """Cancel the live attempt: its in-memory copy is newer than the store's row and only the event loop changes it."""
        run=self.runs[run_id]
        if self.revoke_attempt(run):
            await self.note(run,"Execution capabilities revoked; waiting for bounded in-flight operations","warning")
        return copy.deepcopy(run)

    def revoke_attempt(self,run):
        """Stop a running attempt's capabilities; False when it is not running (already cancelling, or finishing)."""
        if run["status"]!="running" or run["id"] not in self.cancel_flags:
            return False
        self.cancel_flags[run["id"]].set()
        self.policy.revoke(run["id"])
        # The flag is only polled at stage checkpoints (check_active), so on its own it cannot stop an attempt blocked
        # in an in-flight await such as a model call. Cancel the task too, so that await is interrupted now; the store
        # writes and the model reservation settle through their own cancellation-safe paths (to_the_end, finally).
        task=self.tasks.get(run["id"])
        if task is not None and task in self.started:
            task.cancel()
        run["status"]="cancelling"
        return True

    def cancel_stored(self,run_id):
        """Cancel a run no attempt holds; database work only, so it runs in a thread. None when an attempt holds it
        after all (one started meanwhile): that is cancel_attempt's."""
        run=self.store.get(run_id)
        if self.executing(run_id):
            return None
        if run["status"]=="awaiting_approval":
            # Declining model-designed cases sends nothing; a resume brings them back for review. An attempt that
            # started after the read above saved the run first, so this stale copy's save is refused.
            run["status"]="cancelled"
            self.event(run,"Operator declined the model-designed cases; no request was sent","warning")
        return copy.deepcopy(run)

    def executing(self,run_id):
        return run_id in self.tasks and not self.tasks[run_id].done()

    def delete(self,run_id):
        """Delete a run the operator no longer wants, with its events, trace, evidence files and lease journal; database
        work only, so the API runs it in a thread. A run in flight is stopped first, a run waiting for worker cleanup is
        reconciled first, and a run that others retest goes after them: each of those still needs its record."""
        if self.executing(run_id) or run_id in self.starting:
            raise PolicyError("Stop the run before deleting it")
        self.recover(run_id)
        with self.store.lock:
            run=self.store.get(run_id)
            if self.executing(run_id) or run_id in self.starting or run["status"] in {"running","cancelling"}:
                raise PolicyError("Stop the run before deleting it")
            if self.store.retests_of(run_id):
                raise PolicyError("Delete the retests of this run before deleting it")
            self.store.delete_run(run_id)
            self.unsaved.pop(run_id,None)
        self.pruned.add(run_id)
        self.forget_leases()
        return {"deleted":run_id}

    def forget_leases(self):
        """Drop the lease journals of deleted runs from every lease database a runtime has opened. A run whose lease
        database is not open yet stays listed until a runtime opens it; a failure is logged and tried again then."""
        for checksum,runtime in list(self.runtimes.items()):
            done=self.pruned_for.setdefault(checksum,set())
            for run_id in sorted(self.pruned-done):
                try:
                    runtime.leases.forget_run(run_id)
                except Exception as exc:
                    note_failure(f"lease journal of deleted run {run_id}",exc)
                else:
                    done.add(run_id)

    def close_runtimes(self):
        for runtime in list(self.runtimes.values()):
            leases=getattr(runtime,"leases",None)
            if leases is not None:
                try:
                    leases.close()
                except Exception:
                    pass

    def approve_cases(self,run_id,receipt,actor,oracle_checked=()):
        """Record the operator's approval of the exact sealed case set, then resume into black-box execution. The API
        does the database work in a thread (prepare_approved) and launches the attempt on the event loop."""
        return self.launch(self.prepare_approved(run_id,receipt,actor,oracle_checked))

    def prepare_approved(self,run_id,receipt,actor,oracle_checked=()):
        """The approval's record and the resumed attempt's start; database work only. oracle_checked names the
        model-designed cases whose oracle the operator checked: only their pass can resolve a finding in a retest."""
        if self.executing(run_id):
            raise PolicyError("Run is still executing")
        self.recover(run_id,starting=True)
        run=self.store.get(run_id)
        if run["status"]!="awaiting_approval":
            raise PolicyError("Only a run waiting for case approval can be approved")
        if not isinstance(receipt,str) or receipt!=run.get("gate_receipts",{}).get("cases"):
            raise PolicyError("The approval does not match the sealed cases; reload the run and review them again")
        model_cases={c["id"] for c in run["cases"] if c.get("designed_by")=="model"}
        checked=list(oracle_checked) if isinstance(oracle_checked,(list,tuple)) else None
        if checked is None or not all(isinstance(i,str) and i in model_cases for i in checked) or len(set(checked))!=len(checked):
            raise PolicyError("Only the model-designed cases of this sealed set can have their oracle confirmed, each once")
        checked=sorted(checked)
        cases=[{"id":c["id"],"hash":c["hash"],"designed_by":c.get("designed_by")} for c in run["cases"]]
        artifact=self.store.put_evidence(run_id,"operator-attestation",{"kind":"case_approval","actor":actor,"receipt":receipt,"cases":cases,"oracle_checked":checked})
        run["artifacts"].append(artifact)
        run["case_approval"]={"receipt":receipt,"actor":actor,"approved_at":now(),"evidence_id":artifact["id"],"oracle_checked":checked}
        if checked:
            self.event(run,f"Operator {actor} approved {len(cases)} sealed case(s) for black-box execution, confirming the oracle of {len(checked)} model-designed case(s)")
        else:
            self.event(run,f"Operator {actor} approved {len(cases)} sealed case(s) for black-box execution")
        return self.prepare_start(run_id,resume=True)

    def reconcile(self,run_id,attestation,actor):
        # Only the operator can vouch for workers the supervisor could not confirm removed.
        # The run closes but stays unresumable: workers_pending_cleanup remains set, so work continues in a new run.
        if self.executing(run_id):
            raise PolicyError("Run is still executing; wait for bounded workers to return")
        self.recover(run_id)
        run=self.runs.get(run_id) or self.store.get(run_id)
        if run["status"]!="cancelling":
            raise PolicyError("Only a run waiting for worker cleanup can be reconciled")
        artifact=self.store.put_evidence(run_id,"operator-attestation",{"kind":"worker_cleanup","actor":actor,"attestation":attestation})
        run["artifacts"].append(artifact)
        run["gaps"].append("Worker cleanup was attested by the local operator, not confirmed by the supervisor")
        run["status"]="blocked" if run.get("error") else "cancelled"
        self.event(run,"Local operator attested worker cleanup; continue in a new run","warning")
        return copy.deepcopy(run)

    def check_active(self,run):
        if self.cancel_flags[run["id"]].is_set():
            raise asyncio.CancelledError()
        if elapsed_seconds(run)>run["manifest"]["budget"]["max_seconds"]:
            raise PolicyError("Time budget exhausted; remaining work is incomplete")

    async def _run(self, run):
        async def execute(run):
            await workflow.execute(
                run,
                handlers={stage: getattr(self, "_" + stage) for stage in STAGES},
                check=self.check_active,
                note=self.note,
                persist=self.store.persist,
                discard=self.discard_staging_copy,
            )

        return await lifecycle.run_attempt(
            run,
            close_out_attempt=self._close_out_attempt,
            failure_outcome=self._failure_outcome,
            finalize_completion=self._finalize_completion,
            event=self.event,
            started=self.started,
            execute=execute,
        )

    async def _finalize_completion(self, run):
        return await lifecycle.finalize_completion(
            run,
            completion_status=self._completion_status,
            cancel_flags=self.cancel_flags,
            event=self.event,
            record_retest=self.record_retest,
        )

    def _completion_status(self, run):
        return lifecycle.completion_status(run)

    def _failure_outcome(self, run, exc):
        return lifecycle.failure_outcome(run, exc, cancel_flags=self.cancel_flags)

    async def _close_out_attempt(self, run):
        return await lifecycle.close_out_attempt(
            run,
            discard_staging_copy=self.discard_staging_copy,
            policy=self.policy,
            save_final=self.save_final,
            settle_sent_jobs=self.settle_sent_jobs,
        )

    async def save_final(self,run,settle=False,stopping=False):
        await closeout.save_final(run, persist=self.store.persist, settle_sent_jobs=self.settle_sent_jobs,
                                  unsaved=self.unsaved, delays=FINAL_SAVE_RETRY_SECONDS, settle=settle, stopping=stopping)

    def record_retest(self,run):
        closeout.record_retest(run, store=self.store, busy=lambda key: self.executing(key) or key in self.starting)

    def answers(self,run):
        """The paid model answers of this run's armed attempt."""
        from .answers import ModelAnswers
        return ModelAnswers(run,store=self.store,port=self.model_port,lock=self.locks[run["id"]],check_active=lambda: self.check_active(run),
                            time_left=lambda: run["manifest"]["budget"]["max_seconds"]-elapsed_seconds(run))

    def keep_verified_references(self,run,source,items,field,label):
        """Drop citations that do not match the already-read frozen snapshot and record each as a limitation: once
        dropped, nothing rests on it, so the report names it and it does not keep the run from completing. The caller
        reads the snapshot once off the loop and passes it in, so this runs on the event loop and cannot race a
        concurrent deepcopy of the run."""
        for item in items:
            kept,dropped=partition_source_references(item.get(field,[]),source)
            item[field]=kept
            if dropped:
                self.limit(run,f"{label}: dropped {len(dropped)} citation(s) of {str(item.get('id'))[:100]} that do not match the frozen snapshot")

    def limit(self,run,message):
        """Record a capability limit of the engine's own wording once: the report and the console list it, and it does
        not keep the run from completing."""
        limitations=run.setdefault("limitations",[])
        if message not in limitations: limitations.append(message)

    def limits(self,run,messages):
        """Record several capability limits at once, each once (see limit()); a resumed stage that re-adds the same
        ones keeps them single."""
        limitations=run.setdefault("limitations",[])
        limitations.extend(message for message in messages if message not in limitations)

    def stage_answers(self,run):
        """Who answers each role of this run's stages, and which of their answers a resumed stage reuses."""
        from .stage_answers import StageAnswers
        return StageAnswers(run,self.answers(run))

    def runtime(self,run):
        from .worker_runtime import WorkerRuntime,load_config
        config=load_config(run["manifest"].get("runtime_profile","default"))
        checksum=digest(config)
        if run.get("runtime_config_hash") and run["runtime_config_hash"]!=checksum:
            raise PolicyError("Runtime configuration changed; create a new run")
        run["runtime_config_hash"]=checksum
        if checksum not in self.runtimes:
            self.runtimes[checksum]=WorkerRuntime(config)
            # The lease journals of runs deleted before this lease database was open go now.
            self.forget_leases()
            self.runtime_configs[checksum]=config
        return self.runtimes[checksum]

    async def _preflight(self, run):
        return await preflight.execute(
            run,
            answers=self.answers,
            console_origins=self.console_origins,
            database_url=self.database_url,
            discard_staging_copy=self.discard_staging_copy,
            limit=self.limit,
            limits=self.limits,
            note=self.note,
            policy=self.policy,
            get_runtime=self.runtime,
            runtime_configs=self.runtime_configs,
            store=self.store,
        )

    async def _scan_source(self, run):
        return await whitebox.scan_source(
            run,
            cancel_flags=self.cancel_flags,
            check_active=self.check_active,
            discard_staging_copy=self.discard_staging_copy,
            note=self.note,
            get_runtime=self.runtime,
            runtime_configs=self.runtime_configs,
            staged_location=self.staged_location,
            store=self.store,
        )

    def staged_location(self, run, item):
        return whitebox.staged_location(run, item)

    def source(self, run):
        return whitebox.source(run, store=self.store)

    def fitted_source(self, run, source, payload, label):
        return whitebox.fitted_source(run, source, payload, label)

    async def _whitebox(self, run):
        return await whitebox.execute(
            run,
            scan_source=self._scan_source,
            fitted_source=self.fitted_source,
            note=self.note,
            policy=self.policy,
            read_source=self.source,
            stage_answers=self.stage_answers,
            store=self.store,
        )

    async def _adjudication(self, run):
        return await adjudication.execute(
            run,
            fitted_source=self.fitted_source,
            keep_verified_references=self.keep_verified_references,
            limit=self.limit,
            limits=self.limits,
            note=self.note,
            read_source=self.source,
            stage_answers=self.stage_answers,
            store=self.store,
        )

    async def _threat_model(self, run):
        return await threat_model.execute(
            run,
            fitted_source=self.fitted_source,
            keep_verified_references=self.keep_verified_references,
            note=self.note,
            policy=self.policy,
            read_source=self.source,
            stage_answers=self.stage_answers,
        )

    async def _case_design(self, run):
        return await case_design.execute(
            run, limits=self.limits, note=self.note, policy=self.policy, stage_answers=self.stage_answers
        )

    async def _blackbox(self, run):
        return await blackbox.execute(
            run,
            cancel_flags=self.cancel_flags,
            check_active=self.check_active,
            note=self.note,
            policy=self.policy,
            get_runtime=self.runtime,
            store=self.store,
        )

    async def _report(self, run):
        return await report_stage.execute(run, note=self.note, stage_answers=self.stage_answers, store=self.store)
