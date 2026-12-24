"""Physical recovery of synthetic PostgreSQL data only. Each invocation owns its containers."""

import argparse
from contextlib import contextmanager, closing
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import runpy
import secrets
import socket
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time

import psycopg

IMAGE = "public.ecr.aws/docker/library/postgres@sha256:5a5a84b19854a9ffaa54082c166ff4ec27473a361e496e5ea167f298f2da9722"
HOST = "127.0.0.1"


def verify_identity(cut, receiver, run, now):
    if cut["source"] == receiver or cut["run"] != run:
        raise ValueError("Expected different hosts in the same drill attempt")
    if not 0 < cut["point"] <= cut["loss"] <= now:
        raise ValueError("Inconsistent recovery clocks")


def verify_cut(cut, receiver, run, rows, now):
    verify_identity(cut, receiver, run, now)
    n = cut["commits"]
    if n < 3 or rows != (n, 1, n):
        raise ValueError("Missing commits or transactions past the recovery target")


def command(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=90, **kwargs)


def output(*args):
    return command(*args, capture_output=True, text=True).stdout.strip()


@contextmanager
def cluster(*args):
    # An implicitly assigned Docker port can change on restart. Keep the original DSN.
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    cid = output("docker", "run", "-d", "--pull=never", "-p", f"{HOST}:{port}:5432", *args)
    try:
        yield cid, f"postgresql://postgres@{HOST}:{port}/postgres"
    finally:
        command("docker", "rm", "-fv", cid, stdout=subprocess.DEVNULL)


def ready(url):
    for _ in range(60):
        try:
            with psycopg.connect(url, connect_timeout=2) as db:
                if not db.execute("SELECT pg_is_in_recovery()").fetchone()[0]:
                    return
        except psycopg.OperationalError:
            pass
        time.sleep(0.5)
    raise RuntimeError("Disposable PostgreSQL cluster did not become writable")


def probe():
    return runpy.run_path(str(Path(__file__).with_name("recovery-probe.py")))


def hold(role, path, url, pipe):
    """Each child holds its own connection until the parent kills it."""
    api = probe()
    if role == "controller":
        store = api["Store"](path, url)
        store.claim_controller()
        pipe.send(True)
    else:
        leases = api["LeaseStore"](database_url=url)
        cap = leases.issue(**dict(api["BINDING"], repetition=2), max_requests=2, ttl_seconds=30)
        leases.claim(cap, "lost")
        leases.reserve_dispatch(cap, "lost", "first", {"sequence": 2})
        pipe.send(cap)
    pipe.recv()


@contextmanager
def interrupted(role, path, url):
    ctx = multiprocessing.get_context("spawn")
    local, remote = ctx.Pipe()
    child = ctx.Process(target=hold, args=(role, path, url, remote))
    child.start()
    remote.close()
    try:
        if not local.poll(30):
            raise TimeoutError(role)
        yield local.recv()
        if not child.is_alive():
            raise RuntimeError("Premature exit during fault injection")
    finally:
        child.kill()
        child.join(10)
        local.close()
        if child.is_alive():
            raise RuntimeError("Orphaned drill process")


def snapshot(cid, db):
    db.execute("CREATE TABLE live_writes (n integer PRIMARY KEY)")
    # Slow the tiny fixture enough to observe commits while base files are streaming.
    args = ["docker", "exec", "-u", "postgres", cid]
    with subprocess.Popen(
        [
            *args,
            "pg_basebackup",
            "-D",
            "/tmp/base",
            "-X",
            "stream",
            "--checkpoint=fast",
            "--max-rate=8M",
        ]
    ) as backup:
        n = 0
        deadline = time.monotonic() + 60
        while backup.poll() is None:
            if time.monotonic() >= deadline:
                backup.kill()
                raise TimeoutError("Base backup stalled")
            if db.execute("SELECT count(*) FROM pg_stat_progress_basebackup").fetchone()[0]:
                n += 1
                db.execute("INSERT INTO live_writes VALUES (%s)", (n,))
            time.sleep(0.05)
        if backup.returncode or n < 2:
            raise RuntimeError("No confirmed writes during base backup")
    command(*args, "pg_verifybackup", "/tmp/base")
    return n


def archive(cid, db, n, work, url):
    # The last included transaction is only in WAL, never in the base backup.
    db.execute("INSERT INTO live_writes VALUES (%s)", (n + 1,))
    point = time.time()
    (work / "tables").write_text(json.dumps(probe()["fingerprint"](url)))
    segment = db.execute("SELECT pg_walfile_name(pg_create_restore_point('drill_cut'))").fetchone()[0]
    db.execute("INSERT INTO live_writes VALUES (%s)", (n + 2,))
    db.execute("DELETE FROM runs")
    db.execute("SELECT pg_switch_wal()")
    for _ in range(100):
        if db.execute("SELECT (pg_stat_file(%s, true)).size > 0", (f"/tmp/wal/{segment}",)).fetchone()[0]:
            break
        time.sleep(0.2)
    else:
        raise TimeoutError("Target WAL was not archived")
    with (work / "physical.tar.gz").open("wb") as stream:
        command(
            "docker",
            "exec",
            "-u",
            "postgres",
            cid,
            "tar",
            "-C",
            "/tmp",
            "-czf",
            "-",
            "base",
            "wal",
            stdout=stream,
        )
    return point


def capture(work, source, run):
    api = probe()
    path = work / "evidence"
    os.environ["POSTGRES_PASSWORD"] = os.environ["PGPASSWORD"] = secrets.token_hex(24)
    (work / "password").write_text(os.environ["PGPASSWORD"])
    with cluster(
        "-e",
        "POSTGRES_PASSWORD",
        IMAGE,
        "postgres",
        "-c",
        "archive_mode=on",
        "-c",
        "archive_command=mkdir -p /tmp/wal && cp %p /tmp/wal/%f.tmp && mv /tmp/wal/%f.tmp /tmp/wal/%f",
    ) as (cid, url):
        ready(url)
        with (
            closing(api["Store"](path, url)) as store,
            closing(api["LeaseStore"](database_url=url)) as leases,
        ):
            api["seed"](store, leases)
        with (
            interrupted("controller", path, url),
            psycopg.connect(url, autocommit=True) as db,
        ):
            n = snapshot(cid, db)
            with interrupted("worker", path, url) as cap:
                (work / "cap").write_text(json.dumps(cap))
                point = archive(cid, db, n, work, url)
                loss = time.time()
        command("docker", "kill", cid, stdout=subprocess.DEVNULL)
    cut = dict(source=source, run=run, commits=n + 1, point=point, loss=loss)
    (work / "cut").write_text(json.dumps(cut))
    print(f"Source removed after {n} concurrent commits and a WAL-only dispatch")


def fence(api, leases, cap):
    leases.revoke(cap["id"], "lost host")
    for i, operation in enumerate(
        (
            lambda: leases.renew(cap),
            lambda: leases.reserve_dispatch(cap, "lost", "late", {}),
            lambda: leases.finish_dispatch(cap, "lost", "first", {"sequence": 2}, {}),
            lambda: leases.issue(**dict(api["BINDING"], repetition=2), max_requests=2),
        )
    ):
        try:
            operation()
        except api["LeaseError"] as error:
            expected = "already exists" if i == 3 else "revoked"
            if expected not in str(error):
                raise
            continue
        raise ValueError("Stale worker action or duplicate issuance accepted")
    if leases.task(cap["task_id"])["state"] != "outcome_unknown":
        raise ValueError("Lost worker dispatch")


def restore(work, receiver, run, state):
    api = probe()
    os.environ["PGPASSWORD"] = (work / "password").read_text()
    cut = json.loads((work / "cut").read_bytes())
    verify_identity(cut, receiver, run, time.time())
    with cluster("--user", "postgres", "--entrypoint", "sleep", IMAGE, "infinity") as (
        cid,
        url,
    ):
        args = ["docker", "exec", "-u", "postgres", cid]
        with (work / "physical.tar.gz").open("rb") as stream:
            command(
                "docker",
                "exec",
                "-i",
                "-u",
                "postgres",
                cid,
                "tar",
                "-xzf",
                "-",
                "-C",
                "/tmp",
                stdin=stream,
            )
        command(*args, "pg_verifybackup", "/tmp/base")
        command(*args, "touch", "/tmp/base/recovery.signal")
        command(
            *args,
            "pg_ctl",
            "-D",
            "/tmp/base",
            "-l",
            "/tmp/restore.log",
            "start",
            "-o",
            "-c restore_command='cp /tmp/wal/%f %p' -c recovery_target_name=drill_cut -c recovery_target_action=promote",
        )
        ready(url)
        with psycopg.connect(url) as db:
            rows = db.execute("SELECT count(*), min(n), max(n) FROM live_writes").fetchone()
            verify_cut(cut, receiver, run, rows, time.time())
        if api["fingerprint"](url) != json.loads((work / "tables").read_bytes()):
            raise ValueError("Restored public tables differ at the named target")
        with (
            closing(api["LeaseStore"](database_url=url)) as leases,
            closing(api["Store"](work / "evidence", url)) as store,
        ):
            fence(api, leases, json.loads((work / "cap").read_bytes()))
            api["verify"](store, leases, "upgraded")
        print("Verified point-in-time recovery, controller restart, late writes and replay rejection")
        print(
            json.dumps(
                dict(
                    schema="vibe-audit/pitr/v1",
                    writes_during_backup=cut["commits"] - 1,
                    distinct_hosts=run != "local",
                    target="drill_cut",
                    stale_accepted=0,
                )
            ),
            flush=True,
        )
        finished = time.time()
        command(
            sys.executable,
            "scripts/recovery-budget.py",
            str(cut["point"]),
            str(cut["loss"]),
            str(finished),
        )
        if run != "local":
            verifier = runpy.run_path("scripts/verify-drill.py")
            with (state / "snapshot.cms").open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            receipt = dict(schema=verifier["SCHEMA"], environment="synthetic", commit=os.environ["GITHUB_SHA"],
                           source=cut["source"], receiver=receiver, run=cut["run"], ciphertext_sha256=digest,
                           writes=cut["commits"] - 1, target="drill_cut", point=cut["point"], loss=cut["loss"],
                           ready=finished, backup_verified=True, tables_equal=True, evidence_verified=True, lease_fenced=True)
            verifier["verify"](receipt, run, os.environ["GITHUB_SHA"], digest)
            (state / "recovery.json").write_text(json.dumps(receipt, sort_keys=True) + "\n")


def keypair(state):
    command(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:3072",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=synthetic-recovery",
        "-keyout",
        state / "key.pem",
        "-out",
        state / "public.pem",
        stderr=subprocess.PIPE,
    )


def seal(state, work):
    bundle = work / "plain.tar"
    with tarfile.open(bundle, "w") as stream:
        for name in ("cap", "password", "cut", "tables", "evidence", "physical.tar.gz"):
            stream.add(work / name, arcname=name)
    command(
        "openssl",
        "cms",
        "-encrypt",
        "-binary",
        "-aes-256-gcm",
        "-outform",
        "DER",
        "-recip",
        state / "public.pem",
        "-keyopt",
        "rsa_padding_mode:oaep",
        "-in",
        bundle,
        "-out",
        state / "snapshot.cms",
    )


def unseal(state, work):
    # Authentication must finish before any plaintext is extracted.
    bundle = work / "recovered.tar"
    command(
        "openssl",
        "cms",
        "-decrypt",
        "-binary",
        "-inform",
        "DER",
        "-inkey",
        state / "key.pem",
        "-recip",
        state / "public.pem",
        "-in",
        state / "snapshot.cms",
        "-out",
        bundle,
    )
    with tarfile.open(bundle) as stream:
        stream.extractall(work, filter="data")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["key", "capture", "restore", "local"])
    parser.add_argument("state", type=Path, nargs="?")
    args = parser.parse_args()
    if args.phase == "local":
        if args.state:
            parser.error("Local mode creates its own temporary directory")
        with TemporaryDirectory() as tmp:
            execute(args.phase, Path(tmp))
    elif args.state is None:
        parser.error("Provide a private drill directory")
    else:
        execute(args.phase, args.state)


def execute(phase, state):
    local = phase == "local"
    run = "local" if local else os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
    host = hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest()
    if phase in {"key", "local"}:
        keypair(state)
    if phase in {"capture", "local"}:
        with TemporaryDirectory() as tmp:
            capture(Path(tmp), host, run)
            seal(state, Path(tmp))
    if phase in {"restore", "local"}:
        with TemporaryDirectory() as tmp:
            unseal(state, Path(tmp))
            restore(Path(tmp), "simulation" if local else host, run, state)


if __name__ == "__main__":
    main()
