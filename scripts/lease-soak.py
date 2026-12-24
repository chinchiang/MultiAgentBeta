"""Run synthetic dispatches against a disposable cluster with periodic unclean restarts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import json
from math import ceil
import os
from pathlib import Path
import runpy
import secrets
import time

from vibe_audit.lease import LeaseError, LeaseStore

drill = runpy.run_path(str(Path(__file__).with_name("pitr-drill.py")))


def dispatch(item):
    store, run, worker = item
    start = time.monotonic()
    binding = dict(
        run_id=run,
        case_hash="case",
        threat_hash="threat",
        manifest_hash="manifest",
        max_requests=1,
    )
    try:
        cap = store.issue(**binding)
    except LeaseError as error:
        if "already exists" not in str(error):
            raise
        return None
    store.claim(cap, worker)
    store.reserve_dispatch(cap, worker, "first", {"run": run})
    return cap, worker, time.monotonic() - start


def exercise(cid, stores, seconds, restart_seconds):
    times = []
    restarts = 0
    start = time.monotonic()
    restart = start + restart_seconds
    with ThreadPoolExecutor(len(stores)) as pool:
        while time.monotonic() - start < seconds:
            tick = time.monotonic()
            batch = [(s, str(len(times)), str(i)) for i, s in enumerate(stores)]
            (winner,) = [v for v in pool.map(dispatch, batch) if v is not None]
            cap, worker, duration = winner
            times.append(duration)
            if tick >= restart:
                # Lose the server after the durable reservation, before reporting any result.
                drill["output"]("docker", "restart", "-t", "0", cid)
                drill["ready"](stores[0].database_url)
                restarts += 1
                restart = time.monotonic() + restart_seconds
            stores[0].revoke(cap["id"], "synthetic interruption")
            if stores[-1].task(cap["task_id"])["state"] != "outcome_unknown":
                raise RuntimeError("Lost dispatch")
            try:
                stores[int(worker)].finish_dispatch(
                    cap, worker, "first", {"run": batch[0][1]}, {}
                )
            except LeaseError as exc:
                if "revoked" not in str(exc):
                    raise
            else:
                raise RuntimeError("Accepted stale outcome")
            if any(pool.map(dispatch, batch)):
                raise RuntimeError("Duplicate after revocation")
            time.sleep(max(0, tick + 0.5 - time.monotonic()))
    if not restarts:
        raise RuntimeError("No database interruption exercised")
    times.sort()
    print(
        json.dumps(
            dict(
                schema="vibe-audit/lease-soak/v1",
                workers=len(stores),
                seconds=time.monotonic() - start,
                restarts=restarts,
                dispatches=len(times),
                stale_accepted=0,
                duplicates=0,
                **{
                    f"dispatch_p{p}_ms": times[ceil(len(times) * p / 100) - 1] * 1000
                    for p in (95, 99)
                },
            )
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=15)
    parser.add_argument("--restart-seconds", type=int, default=5)
    args = parser.parse_args()
    if not 2 <= args.restart_seconds <= args.seconds - 2:
        parser.error("Leave at least two seconds on either side of the first restart")
    os.environ["POSTGRES_PASSWORD"] = os.environ["PGPASSWORD"] = secrets.token_hex(24)
    with (
        drill["cluster"]("-e", "POSTGRES_PASSWORD", drill["IMAGE"]) as (cid, url),
        ExitStack() as stack,
    ):
        drill["ready"](url)
        stores = [
            stack.enter_context(closing(LeaseStore(database_url=url))) for _ in range(6)
        ]
        exercise(cid, stores, args.seconds, args.restart_seconds)
