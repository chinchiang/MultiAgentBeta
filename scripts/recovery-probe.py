"""Exercise Store and LeaseStore only on the disposable databases in recovery-drill.sh."""

import hashlib
import json
from pathlib import Path
import sys

import psycopg
from psycopg import sql

from vibe_audit.lease import LeaseError, LeaseStore
from vibe_audit.store import Store

BINDING = dict(
    run_id="drill",
    case_hash="case",
    threat_hash="threat",
    manifest_hash="manifest",
    operation="http_case",
    repetition=0,
)


def fingerprint(url):
    """Compare every public table before a restored application can migrate or write."""
    result = {}
    with psycopg.connect(url) as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        tables = conn.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname='public'"
        ).fetchall()
        for (name,) in tables:
            query = sql.SQL(
                "SELECT to_jsonb(t)::text AS data FROM public.{} t ORDER BY data"
            ).format(sql.Identifier(name))
            digest = hashlib.sha256()
            count = 0
            for (row,) in conn.execute(query):
                digest.update(row.encode() + b"\n")
                count += 1
            result[name] = [count, digest.hexdigest()]
    for name in (
        "runs",
        "jobs",
        "worker_tasks",
        "worker_leases",
        "worker_dispatches",
        "settings",
    ):
        if not result[name][0]:
            raise ValueError("Drill missing journal rows")
    return result


def seed(store, leases):
    receipts = [
        store.put_evidence("drill", "synthetic", {"value": n}) for n in range(2)
    ]
    tasks = []
    for n in range(2):
        cap = leases.issue(
            **dict(BINDING, repetition=n), max_requests=1, ttl_seconds=30
        )
        tasks.append(cap["task_id"])
        leases.claim(cap, "drill-worker")
        leases.reserve_dispatch(cap, "drill-worker", "request", {"sequence": n})
        if n == 0:
            leases.finish_dispatch(
                cap, "drill-worker", "request", {"sequence": n}, {"ok": True}
            )
            leases.finish_task(cap, "drill-worker", {"status": "completed"})
    case = {"id": "case", "hash": "case"}
    store.save(
        {
            "id": "drill",
            "manifest": {},
            "status": "running",
            "stage": "blackbox",
            "artifacts": receipts,
            "cases": [case],
            "executions": [],
            "gaps": [],
            "tasks": tasks,
        }
    )
    job = store.job("drill", case)
    store.update_job(job, "sent", {"case_hash": "case", "repetition": 1})
    store.save_setting("drill", "marker", {"value": "before"})


def check_evidence(store, run):
    if len(run["artifacts"]) != 2:
        raise ValueError("Missing receipt")
    for n, record in enumerate(run["artifacts"]):
        if store.evidence(record, "drill")["content"] != {"value": n}:
            raise ValueError("Unexpected evidence")


def verify(store, leases, name):
    run = store.get("drill")
    check_evidence(store, run)
    done, pending = map(leases.task, run["tasks"])
    if (
        store.settings("drill") != [{"value": "before"}]
        or done["state"] != "finished"
        or leases.finished_result(**BINDING) != {"status": "completed"}
        or pending["state"] != "sent"
        or [j["status"] for j in store.jobs("drill")] != ["sent"]
    ):
        raise ValueError("Incomplete recovery")
    if name == "original":
        return
    # Fence the old worker before admitting a controller on the restored database.
    leases.revoke(pending["lease_id"], "recovery drill")
    if leases.task(pending["id"])["state"] != "outcome_unknown":
        raise ValueError("Lost pending dispatch")
    for n in range(2):
        try:
            leases.issue(**dict(BINDING, repetition=n), max_requests=1)
        except LeaseError as exc:
            if "already exists" not in str(exc):
                raise
        else:
            raise ValueError("Replayed recovered task")
    if name == "upgraded":
        from vibe_audit.service import Engine

        Engine(store)
        recovered = store.get("drill")
        if (
            recovered["status"] != "incomplete"
            or [e["status"] for e in recovered["executions"]] != ["outcome_unknown"]
            or [j["status"] for j in store.jobs("drill")] != ["finished"]
        ):
            raise ValueError("Unexpected controller recovery")
        store.save_setting("drill", "marker", {"value": "after"})
        if store.settings("drill") != [{"value": "after"}]:
            raise ValueError("Upgraded store is not writable")
        path = store.artifacts / run["artifacts"][1]["filename"]
        saved = path.read_bytes()
        try:
            path.unlink()
            for damaged in (None, saved + b"!", run["artifacts"][0]["filename"]):
                if isinstance(damaged, bytes):
                    path.write_bytes(damaged)
                elif damaged:
                    path.write_bytes((store.artifacts / damaged).read_bytes())
                try:
                    check_evidence(store, run)
                except (FileNotFoundError, ValueError):
                    continue
                raise ValueError("Damaged evidence accepted")
        finally:
            path.write_bytes(saved)
        check_evidence(store, run)


if __name__ == "__main__":
    port, path, name = sys.argv[1:]
    if name not in {"original", "upgraded", "rollback"} or not port.isdecimal():
        raise ValueError("Expected a drill database")
    url = f"postgresql://postgres@127.0.0.1:{port}/{name}"
    expected = Path(path).parent / "tables.json"
    if name != "original" and fingerprint(url) != json.loads(expected.read_bytes()):
        raise ValueError("Backup table mismatch before migration")
    store = Store(Path(path), url)
    leases = LeaseStore(database_url=url)
    try:
        if name == "original":
            seed(store, leases)
            expected.write_text(json.dumps(fingerprint(url), sort_keys=True))
        verify(store, leases, name)
        print(name, "verified")
    finally:
        leases.close()
        store.close()
