from __future__ import annotations

import asyncio
import builtins
import contextvars
import functools
import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
import time
import uuid
import weakref
from contextlib import contextmanager
from pathlib import Path

from .diagnostics import note_failure
from .domain import digest, now


_SURROGATE = re.compile("[\ud800-\udfff]")
# The first SQLite with RETURNING, which a run's save uses to read back its new version.
SQLITE_RETURNING = (3, 35)


def scrub(value):
    """Replace lone surrogates, which untrusted \\udXXX escapes can create and UTF-8 storage cannot hold."""
    if isinstance(value, str):
        return _SURROGATE.sub("\ufffd", value)
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, dict):
        return {scrub(key) if isinstance(key, str) else key: scrub(item) for key, item in value.items()}
    return value


def private_dirs(*paths):
    """Runs, evidence and reports are readable only by the console's own account.

    The HTTP session guards the API, but other local accounts are also adversaries: on POSIX the data
    directories are owner-only, and a directory that cannot be made so stops the console from starting."""
    if os.name != "posix":
        return
    for path in paths:
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        if stat.S_IMODE(os.stat(path).st_mode) & 0o077:
            raise PermissionError(f"Data directory {path} is accessible to other local accounts; make it owner-only (chmod 700)")


SUMMARY_FIELDS = ("id", "name", "mode", "status", "stage", "created_at", "updated_at", "usage", "usage_unknown", "error", "error_zh",
                  "workers_pending_cleanup", "deployment_changed")


# Every statement, written once with SQLite's "?" placeholders; a Store converts the table to its dialect at construction,
# so no SQL is rewritten per call and tests can check the constants. Values are always bound, never spliced in.
SQL = {
    # version counts the run's saves; writer is a token of the in-memory copy whose save the row holds (Store.save).
    "create_runs": "CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated TEXT NOT NULL, "
                   "version INTEGER NOT NULL DEFAULT 0, writer TEXT)",
    "create_jobs": "CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, case_id TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL)",
    "create_entity_versions": "CREATE TABLE IF NOT EXISTS entity_versions (run_id TEXT NOT NULL, kind TEXT NOT NULL, entity_id TEXT NOT NULL, version TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(run_id,kind,entity_id,version))",
    "create_relations": "CREATE TABLE IF NOT EXISTS relations (run_id TEXT NOT NULL, version TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(run_id,version))",
    "create_settings": "CREATE TABLE IF NOT EXISTS settings (kind TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(kind,id))",
    "create_events": "CREATE TABLE IF NOT EXISTS events (run_id TEXT NOT NULL, seq INTEGER NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(run_id,seq))",
    # A calibration round of the benchmark (#284): its settings, state and, once run, its records and report.
    "create_calibration_rounds": "CREATE TABLE IF NOT EXISTS calibration_rounds (id TEXT PRIMARY KEY, payload TEXT NOT NULL, created TEXT NOT NULL)",
    "upsert_calibration_round": "INSERT INTO calibration_rounds VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
    "calibration_round": "SELECT payload FROM calibration_rounds WHERE id=?",
    "calibration_rounds": "SELECT payload FROM calibration_rounds ORDER BY created DESC, id",
    "delete_calibration_round": "DELETE FROM calibration_rounds WHERE id=?",
    "last_event": "SELECT max(seq) FROM events WHERE run_id=?",
    "insert_event": "INSERT INTO events VALUES (?,?,?) ON CONFLICT DO NOTHING",
    "events": "SELECT payload FROM events WHERE run_id=? ORDER BY seq",
    "events_after": "SELECT payload FROM events WHERE run_id=? AND seq>? ORDER BY seq",
    "all_events": "SELECT run_id,payload FROM events ORDER BY run_id,seq",
    # A run's first save inserts version 1; every later one updates the row only if it still holds what this copy
    # last read or wrote, so a save from a stale copy changes nothing and raises RunConflict instead.
    "insert_run": "INSERT INTO runs (id,payload,updated,version,writer) VALUES (?,?,?,1,?) ON CONFLICT(id) DO NOTHING RETURNING version",
    "update_run": "UPDATE runs SET payload=?,updated=?,version=version+1,writer=? WHERE id=? AND (version=? OR writer=?) RETURNING version",
    "run_columns": "SELECT * FROM runs LIMIT 0",
    "add_run_version": "ALTER TABLE runs ADD COLUMN version INTEGER NOT NULL DEFAULT 0",
    "add_run_writer": "ALTER TABLE runs ADD COLUMN writer TEXT",
    "insert_entity": "INSERT INTO entity_versions VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING",
    "insert_relation": "INSERT INTO relations VALUES (?,?,?) ON CONFLICT DO NOTHING",
    "entities": "SELECT kind,entity_id,version,payload FROM entity_versions WHERE run_id=? ORDER BY kind,entity_id",
    "entity_keys": "SELECT kind,entity_id,version FROM entity_versions WHERE run_id=?",
    "relation_keys": "SELECT version FROM relations WHERE run_id=?",
    "relations": "SELECT payload FROM relations WHERE run_id=?",
    "upsert_setting": "INSERT INTO settings VALUES (?,?,?) ON CONFLICT(kind,id) DO UPDATE SET payload=excluded.payload",
    "settings": "SELECT payload FROM settings WHERE kind=? ORDER BY id",
    "run": "SELECT payload,version FROM runs WHERE id=?",
    "runs": "SELECT payload,version FROM runs ORDER BY updated DESC",
    "insert_job": "INSERT INTO jobs VALUES (?,?,?,?,?)",
    "update_job": "UPDATE jobs SET status=?,payload=? WHERE id=? AND status IN ('prepared','sent')",
    "finish_job": "UPDATE jobs SET status='finished',payload=? WHERE id=? AND run_id=? AND case_id=? AND status IN ('prepared','sent')",
    "jobs": "SELECT id,case_id,status,payload FROM jobs WHERE run_id=?",
    "delete_run": "DELETE FROM runs WHERE id=?",
    "delete_jobs": "DELETE FROM jobs WHERE run_id=?",
    "delete_events": "DELETE FROM events WHERE run_id=?",
    "delete_entities": "DELETE FROM entity_versions WHERE run_id=?",
    "delete_relations": "DELETE FROM relations WHERE run_id=?",
}

# Only a completed run is done for good: incomplete, failed, blocked and cancelled runs stay resumable (service
# offers a resume for them), and running, cancelling and awaiting_approval runs are still in flight. So retention
# prunes only completed runs, and keeps every other status whatever its age.
PRUNABLE_STATUSES = frozenset({"completed"})


def placeholders(text: str, postgres: bool) -> str:
    """One statement written with ? placeholders, as the driver wants it: psycopg binds with %s, sqlite3 with ?."""
    return text.replace("?", "%s") if postgres else text


def dialect(statements: dict, postgres: bool) -> dict:
    """Every statement of a table in the driver's dialect."""
    return {name: placeholders(text, postgres) for name, text in statements.items()}


async def to_the_end(work, *args):
    """Run work in a thread and wait until it has ended, even when the caller is cancelled meanwhile: the thread goes
    on regardless, so a caller that stopped waiting could not know what it did. Returns the finished future and the
    cancellation that came meanwhile (None if none came), for the caller to raise once it has acted on the outcome.

    It is what asyncio.to_thread does, but on the executor's own future rather than a task: a loop that closes cancels
    every task it still has, and a cancelled task would end the wait while the thread still runs."""
    done = asyncio.get_running_loop().run_in_executor(None, functools.partial(contextvars.copy_context().run, work, *args))
    stopped = None
    while not done.done():
        try:
            # wait() leaves the thread's future alone when this task is cancelled; each cancellation is kept for after.
            await asyncio.wait({done})
        except asyncio.CancelledError as exc:
            stopped = exc
    return done, stopped


class RunNotFound(KeyError):
    """Only an unknown run is a 404; any other KeyError is a bug and must not read as one."""


class RunConflict(RuntimeError):
    """A stale run version or a job transition inconsistent with the current journal."""


class ControllerBusy(RuntimeError):
    """Another process already controls this data directory or database."""


# The controller claims: one per data directory and one per database. Startup recovery marks every running run
# interrupted and deletes staged copies, which would break the runs of a controller that is still live. A claim is
# this process's, shared by each store that takes it (tests restart an engine in place), and released when the last of
# them closes; another process waits CONTROLLER_WAIT_SECONDS, so one that is shutting down can let go, then is refused.
CONTROLLER_WAIT_SECONDS = 10
# pg_try_advisory_lock takes one bigint; this one is the first eight bytes of sha256("vibe-audit controller"), signed.
CONTROLLER_LOCK_KEY = int.from_bytes(hashlib.sha256(b"vibe-audit controller").digest()[:8], "big", signed=True)


class _Claim:
    def __init__(self, handle):
        self.handle = handle
        self.pid = os.getpid()
        self.holders = 0


_CLAIMS: dict[str, _Claim] = {}
_CLAIMS_GUARD = threading.Lock()


def _until_free(attempt, wait: float):
    """The handle attempt() returns once the lock is free, or None when it is still held after wait seconds."""
    deadline = time.monotonic() + wait
    while True:
        handle = attempt()
        if handle is not None or time.monotonic() >= deadline:
            return handle
        time.sleep(0.2)


def _lock_directory(root: Path):
    def attempt():
        handle = os.fdopen(os.open(root / "controller.lock", os.O_RDWR | os.O_CREAT, 0o600), "r+b")
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            return None
        return handle
    handle = _until_free(attempt, CONTROLLER_WAIT_SECONDS)
    if handle is None:
        raise ControllerBusy(f"Another Vibe Audit process already uses the data directory {root}; stop it or choose another directory")
    return handle


def _lock_database(connect, wait: float):
    """A session-level advisory lock on a connection of its own, so the store's reconnects never drop it unseen."""
    conn = connect()
    try:
        held = _until_free(lambda: conn if conn.execute("SELECT pg_try_advisory_lock(%s)", (CONTROLLER_LOCK_KEY,)).fetchone()[0] else None, wait)
    except BaseException:
        conn.close()
        raise
    if held is None:
        conn.close()
        raise ControllerBusy("Another Vibe Audit process already controls this database; stop it before starting another")
    return held


def _hold(key: str, acquire):
    with _CLAIMS_GUARD:
        claim = _CLAIMS.get(key)
        # A forked child inherits its parent's claims; sharing the parent's database session would corrupt it.
        if claim is None or claim.pid != os.getpid():
            claim = _CLAIMS[key] = _Claim(acquire())
        claim.holders += 1


def _confirm_database(key: str, connect):
    """The advisory lock lives as long as its session: a database restart ends both, and another process may hold
    the lock by now. A dead session is replaced and the lock taken again, or ControllerBusy is raised. This runs while
    the console serves requests, so the lock is tried once: a process that took it over will not let go."""
    import psycopg
    with _CLAIMS_GUARD:
        claim = _CLAIMS.get(key)
        if claim is None or claim.pid != os.getpid():
            # A forked child must not touch the session it inherited: it takes a lock of its own, or is refused.
            claim = _CLAIMS[key] = _Claim(_lock_database(connect, 0))
            claim.holders = 1
            return
        try:
            claim.handle.execute("SELECT 1")
            return
        except psycopg.Error:
            try:
                claim.handle.close()
            except psycopg.Error:
                pass
        claim.handle = _lock_database(connect, 0)


def _release(key: str):
    with _CLAIMS_GUARD:
        claim = _CLAIMS.get(key)
        if claim is None or claim.pid != os.getpid():
            return
        claim.holders -= 1
        if claim.holders == 0:
            del _CLAIMS[key]
            claim.handle.close()


class Store:
    """Durable job journal. PostgreSQL for live; SQLite only for local synthetic demo."""

    def __init__(self, data_dir: str | Path, database_url: str | None = None):
        self.root = Path(data_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir(exist_ok=True, mode=0o700)
        private_dirs(self.root, self.artifacts)
        self.lock = threading.RLock()
        self.transacting = False
        # What the outermost transaction undoes in memory if it rolls back, and what it does once it commits.
        self.undo: list = []
        self.committed: list = []
        # run id -> (the in-memory copy whose save the row may hold, that copy's token), while that save's outcome is
        # unknown: from the write until its transaction commits. The copy itself is held, not its id(), so no other copy
        # can be mistaken for it; once the commit is known the entry goes and the version alone decides.
        self.writers: dict[str, tuple[dict, str]] = {}
        # run id -> the (kind, id, version) entity keys and relation digests already stored for it, read from the
        # database on the run's first save here. Rows are never deleted, and only this controller writes them.
        self.stored: dict[str, tuple[set, set]] = {}
        # event loop -> run id -> the lock that makes saves of the run from that loop take turns (persist, finish). An
        # asyncio lock serves one loop, and tests drive one store from several in turn; a loop that is gone takes its
        # locks with it.
        self.persisting: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
        # Callbacks told the id of each run a committed transaction wrote or removed (watch); their own lock, so one
        # can be added or removed while a writer's thread is telling the others.
        self.watchers: list = []
        self.watch_lock = threading.Lock()
        self.claims: list[str] = []
        self.postgres = bool(database_url)
        self.database_url = database_url
        self.sql = dialect(SQL, self.postgres)
        if database_url:
            self.conn = self._connect()
        else:
            if sqlite3.sqlite_version_info < SQLITE_RETURNING:
                # A run's save reads back its new version with RETURNING.
                raise RuntimeError("The SQLite library is older than 3.35; use a Python built with SQLite 3.35 or newer")
            self.conn = sqlite3.connect(str(self.root / "demo.sqlite3"), check_same_thread=False, isolation_level=None)
            self.conn.execute("PRAGMA journal_mode=WAL")
        for name in ("create_runs", "create_jobs", "create_entity_versions", "create_relations", "create_settings", "create_events",
                     "create_calibration_rounds"):
            self._execute(self.sql[name])
        # A runs table made before runs had a version gains the two columns; its rows start at version 0. This runs
        # before the controller claim, so a second process may add a column first: what counts is that both exist.
        for column in ("version", "writer"):
            if column not in self._run_columns():
                try:
                    self._execute(self.sql["add_run_" + column])
                except Exception:
                    if column not in self._run_columns():
                        raise

    def _run_columns(self) -> set:
        return {column[0] for column in self._execute(self.sql["run_columns"]).description}

    def claim_controller(self):
        """Claim the data directory, and the database when there is one, for this process; raises ControllerBusy.

        Called again before acting on what a lost attempt left behind: a database restart releases the database
        claim, so it is confirmed or taken again."""
        directory, database = "dir:" + str(self.root), "db:" + str(self.database_url)
        if directory not in self.claims:
            _hold(directory, lambda: _lock_directory(self.root))
            self.claims.append(directory)
        if not self.postgres:
            return
        if database in self.claims:
            _confirm_database(database, self._connect)
        else:
            _hold(database, lambda: _lock_database(self._connect, CONTROLLER_WAIT_SECONDS))
            self.claims.append(database)

    def confirm_controller(self):
        """Before a write, confirm this store still holds the database claim it took: the lock lives on a session of
        its own, which a database restart, an idle timeout or a proxy can end unseen, and another process may then
        start and recover this one's live runs. A claim that cannot be taken back raises ControllerBusy, so this
        process stops writing. One round trip on the lock's connection; nothing for SQLite or an unclaimed store."""
        database = "db:" + str(self.database_url)
        if self.postgres and database in self.claims:
            _confirm_database(database, self._connect)

    def _connect(self):
        import psycopg
        conn = psycopg.connect(self.database_url, autocommit=True, connect_timeout=5)
        # A SQL_ASCII database or client encoding hands every text column back as undecoded bytes.
        # Compare the names the server reports: asking for the Python codec raises for an encoding Python lacks.
        if any(conn.info.parameter_status(name) != "UTF8" for name in ("server_encoding", "client_encoding")):
            conn.close()
            raise ValueError("The PostgreSQL database and connection must use UTF8 encoding")
        return conn

    def _execute(self, sql, args=()):
        """Run one statement from self.sql (or a bare BEGIN/COMMIT/ROLLBACK) with its bound values."""
        if not self.postgres:
            return self.conn.execute(sql, args)
        import psycopg
        try:
            return self.conn.execute(sql, args)
        except psycopg.OperationalError:
            # A database restart drops the connection. Outside a transaction the statement is repeated once on a new
            # connection; inside one the statements before it are lost with the connection, so the error stands.
            if self.transacting:
                raise
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = self._connect()
            # Whatever dropped this connection most likely ended the lock's session too.
            self.confirm_controller()
            return self.conn.execute(sql, args)

    @contextmanager
    def transaction(self):
        """Nested callers share the outer atomic boundary under the same lock."""
        with self.lock:
            # On PostgreSQL only this method begins a transaction (the connection autocommits), so its own flag says
            # whether a caller's is open. The connection's status cannot: one a dropped session closed reads UNKNOWN,
            # and the next transaction would take it for an outer one, send no BEGIN and autocommit each statement.
            active = self.transacting if self.postgres else self.conn.in_transaction
            if not active:
                self._execute("BEGIN")
                self.transacting = True
                self.undo = []
                self.committed = []
            try:
                yield
                if not active:
                    self._execute("COMMIT")
                    for step in self.committed:
                        step()
            except BaseException:
                if not active:
                    try:
                        self._execute("ROLLBACK")
                    except Exception:
                        # A connection the failure itself closed has nothing left to roll back.
                        pass
                    for step in reversed(self.undo):
                        step()
                raise
            finally:
                if not active:
                    self.transacting = False
                    self.undo = []
                    self.committed = []

    def watch(self, callback):
        """Have callback(run_id) called once a committed transaction has written or removed that run, and return the
        function that stops it. It runs in the writer's thread with the store locked, so it must not block or read the
        store; an error it raises is logged and never fails the save. A rolled-back transaction tells no one."""
        with self.watch_lock:
            self.watchers.append(callback)
        def unwatch():
            with self.watch_lock:
                if callback in self.watchers:
                    self.watchers.remove(callback)
        return unwatch

    def _tell(self, run_id: str):
        with self.watch_lock:
            watchers = list(self.watchers)
        for callback in watchers:
            try:
                callback(run_id)
            except Exception as exc:
                note_failure("store watcher", exc)

    def save(self, run: dict):
        """Write the run from a thread or synchronous code; on the event loop, await persist() instead.

        Raises RunConflict, writing nothing, when another save has overtaken the copy given: see _write_run."""
        with self.lock:
            known = run.get("version")
            run["version"] = self.write(run, self.snapshot(run))
            if self.transacting:
                # Inside a caller's transaction (finish_job): if that rolls back, the row keeps its version and so does
                # the copy.
                self.undo.append(lambda: run.__setitem__("version", known) if known is not None else run.pop("version", None))

    async def persist(self, run: dict):
        """Save from the event loop: the snapshot is taken here, the database work runs in a thread, and the loop
        serves other requests meanwhile. Saves of one run take turns, so a snapshot is never overwritten by an earlier
        one whose thread happened to finish later."""
        async with self._turn(run["id"]):
            text = self.snapshot(run)
            # The thread reads only the text; the copy is passed for who it is, never read there.
            await self._outlast(run, self.write, run, text)

    async def _outlast(self, run: dict, work, *args):
        """Run a save's database work in a thread and give the copy the version it wrote. A cancelled caller does not
        end the save early: the thread goes on regardless and its write may land, so the run's turn lasts until it
        has. The copy then knows the version the row holds, no later save of the run overlaps the thread, and the
        cancellation is raised after."""
        saving, stopped = await to_the_end(work, *args)
        if stopped is None:
            run["version"] = saving.result()
            return
        # Stopped meanwhile: a save that landed still gives its version. A save that failed gives way to the
        # cancellation, which is what the caller asked for; its failure is logged, and is the cancellation's cause,
        # so a caller can tell an overtaken copy (RunConflict) from a save that may be tried again.
        failure = saving.exception()
        if failure is None:
            run["version"] = saving.result()
            raise stopped
        note_failure(f"run {run['id']} save cancelled", failure)
        raise stopped from failure

    def _turn(self, run_id: str) -> asyncio.Lock:
        return self.persisting.setdefault(asyncio.get_running_loop(), {}).setdefault(run_id, asyncio.Lock())

    def forget(self, run_id: str):
        """Drop what the store keeps in memory for a run's saves once nothing is saving it: a later save reads the
        stored keys again, and a lock is made again when needed."""
        self.stored.pop(run_id, None)
        for locks in list(self.persisting.values()):
            lock = locks.get(run_id)
            if lock is not None and not lock.locked():
                del locks[run_id]

    def prune_runs(self, before: str) -> list[str]:
        """Delete completed runs last updated before `before` (an ISO-8601 UTC timestamp), with their jobs, events,
        entity versions, relations and evidence files, and return the ids pruned. A run that is still resumable or in
        flight (anything but completed) is kept whatever its age, as is any run updated at or after `before`."""
        with self.lock:
            rows = self._execute(self.sql["runs"]).fetchall()
            expired = [run for run in (json.loads(payload) for payload, _ in rows)
                       if run.get("status") in PRUNABLE_STATUSES and run.get("updated_at", "") < before]
            self._remove(expired)
        return [run["id"] for run in expired]

    def delete_run(self, run_id: str) -> dict:
        """Delete one run with its jobs, events, entity versions, relations and evidence files, and return the run as
        it was stored. The caller (Engine.delete) decides whether the run may go; this only removes it."""
        with self.lock:
            run = self.get(run_id)
            self.confirm_controller()
            self._remove([run])
        return run

    def _remove(self, runs: builtins.list[dict]):
        """The row deletes share one transaction; the evidence files and the in-memory bookkeeping follow once the rows
        are gone, so a rollback never leaves a file deleted for a row that survived."""
        with self.lock:
            with self.transaction():
                for run in runs:
                    for statement in ("delete_run", "delete_jobs", "delete_events", "delete_entities", "delete_relations"):
                        self._execute(self.sql[statement], (run["id"],))
                    # A follower of a removed run learns it will have no more events.
                    self.committed.append(functools.partial(self._tell, run["id"]))
            for run in runs:
                for artifact in run.get("artifacts", []):
                    filename = artifact.get("filename")
                    # Only a name under the artifacts directory, never a path the record could have redirected.
                    if filename and "/" not in filename and "\\" not in filename:
                        (self.artifacts / filename).unlink(missing_ok=True)
                self.writers.pop(run["id"], None)
                self.forget(run["id"])

    def retests_of(self, run_id: str) -> builtins.list[str]:
        """The ids of the stored runs that retest this one."""
        with self.lock:
            rows = self._execute(self.sql["runs"]).fetchall()
        return [run["id"] for run in (json.loads(payload) for payload, _ in rows)
                if (run.get("manifest") or {}).get("parent_run_id") == run_id]

    def snapshot(self, run: dict) -> str:
        """The run as it is now, as the text a write stores: only serialization, cheap enough for the event loop."""
        run["updated_at"] = now()
        text = json.dumps(run, ensure_ascii=False)
        if _SURROGATE.search(text):
            # Model or target JSON carried an invalid escape; keep the run saveable rather than stuck as running.
            # scrub rebuilds the dict: the copy's own identity (see _write_run) is kept by refilling it in place.
            clean = scrub(run)
            run.clear()
            run.update(clean)
            text = json.dumps(run, ensure_ascii=False)
        return text

    def write(self, copy: dict, text: str) -> int:
        """Store a snapshot (text) of the in-memory copy of a run, and return the row's version.

        Its events are appended to their own table, so a run with thousands of them is not rewritten whole on every
        event, and an event once stored is never rewritten. Runs in a thread when the snapshot came from the loop."""
        self.confirm_controller()
        run = json.loads(text)
        events = run.pop("events", None) or []
        # The version lives in its own column: the body never carries a stale one.
        known = run.pop("version", None)
        payload = json.dumps(run, ensure_ascii=False)
        with self.transaction():
            version = self._write_run(run["id"], copy, known, payload, run["updated_at"])
            # Told once the outermost transaction commits, so a follower only ever reads what is stored.
            self.committed.append(functools.partial(self._tell, run["id"]))
            stored = self._execute(self.sql["last_event"], (run["id"],)).fetchone()[0] or 0
            for event in events[stored:]:
                self._execute(self.sql["insert_event"], (run["id"], event["seq"], json.dumps(event, ensure_ascii=False)))
            from .traceability import entities_and_links
            entities, links = entities_and_links(run)
            # Only versions and links not stored yet are written: a save after one event does not send every case,
            # threat and execution of the run again.
            stored_entities, stored_links = self._stored_keys(run["id"])
            for item in entities:
                key = (item["kind"], item["id"], item["version"])
                if key in stored_entities:
                    continue
                self._execute(self.sql["insert_entity"], (run["id"],item["kind"],item["id"],item["version"],json.dumps(item["value"],ensure_ascii=False)))
                self._remember(stored_entities, key)
            for item in links:
                link = digest(item)
                if link in stored_links:
                    continue
                self._execute(self.sql["insert_relation"], (run["id"],link,json.dumps(item,ensure_ascii=False)))
                self._remember(stored_links, link)
        return version

    def _stored_keys(self, run_id: str) -> tuple[set, set]:
        """The entity keys and relation digests stored for the run, read once per store."""
        if run_id not in self.stored:
            entities = {tuple(row) for row in self._execute(self.sql["entity_keys"], (run_id,)).fetchall()}
            links = {row[0] for row in self._execute(self.sql["relation_keys"], (run_id,)).fetchall()}
            self.stored[run_id] = (entities, links)
        return self.stored[run_id]

    def _remember(self, keys: set, key):
        """Count a row as stored; a rollback of the transaction that wrote it takes it back out."""
        keys.add(key)
        self.undo.append(lambda: keys.discard(key))

    def _write_run(self, run_id: str, copy: dict, known, payload: str, updated: str) -> int:
        """Store the run's row if this copy has seen every save of it, and return the version the row now holds.

        A copy has seen them all when the row still has the version the copy last read or wrote, or when its last
        save is this copy's own: a save whose reply was lost (a dropped connection, a failed commit) may have landed,
        and the copy that sent it still holds everything it wrote. Any other copy is stale: an engine attempt's copy
        that a decision overtook, or a decision's that an attempt overtook. Writing it would undo the other save's
        changes, so RunConflict is raised and nothing is written. known is the version the copy holds (None for a copy
        never saved)."""
        previous = self.writers.get(run_id)
        token = previous[1] if previous and previous[0] is copy else uuid.uuid4().hex
        # Recorded before the write: if its reply is lost, the next save of this copy still owns the row.
        entry = (copy, token)
        self.writers[run_id] = entry
        row = None
        if known is None:
            row = self._execute(self.sql["insert_run"], (run_id, payload, updated, token)).fetchone()
        if row is None:
            # A copy never saved that finds the row taken matches by its token alone: version -1 is never stored.
            row = self._execute(self.sql["update_run"], (payload, updated, token, run_id, -1 if known is None else known, token)).fetchone()
        if row is None:
            if previous is None:
                self.writers.pop(run_id, None)
            else:
                self.writers[run_id] = previous
            raise RunConflict("The run was changed by another action since this copy was read; reload it and try again")
        # Once the commit is known, the copy's version says everything; the copy is no longer held.
        self.committed.append(lambda: self.writers.pop(run_id) if self.writers.get(run_id) is entry else None)
        return row[0]

    def trace(self, run_id: str):
        from .traceability import entities_and_links
        # Versions are content digests with no order of their own; the run as it is now marks the current one.
        current={(item["kind"],item["id"],item["version"]) for item in entities_and_links(self.get(run_id))[0]}
        with self.lock:
            entities=[{"kind":r[0],"id":r[1],"version":r[2],"current":(r[0],r[1],r[2]) in current,"value":json.loads(r[3])} for r in self._execute(self.sql["entities"],(run_id,)).fetchall()]
            links=[json.loads(r[0]) for r in self._execute(self.sql["relations"],(run_id,)).fetchall()]
        entities.sort(key=lambda item:(item["kind"],item["id"],not item["current"]))
        return {"run_id":run_id,"entities":entities,"links":links}

    def save_setting(self, kind: str, key: str, value: dict):
        with self.lock:
            # A project or model profile is a write like a run's: a process whose database claim was taken writes none.
            self.confirm_controller()
            self._execute(self.sql["upsert_setting"], (kind,key,json.dumps(value,ensure_ascii=False)))

    def settings(self, kind: str):
        with self.lock:
            return [json.loads(r[0]) for r in self._execute(self.sql["settings"],(kind,)).fetchall()]

    def save_calibration_round(self, calibration_round: dict):
        with self.lock:
            # Like a setting, a round is written only by the process that holds the database claim.
            self.confirm_controller()
            self._execute(self.sql["upsert_calibration_round"],
                          (calibration_round["id"], json.dumps(calibration_round, ensure_ascii=False), calibration_round["created_at"]))

    def calibration_round(self, round_id: str) -> dict | None:
        with self.lock:
            row = self._execute(self.sql["calibration_round"], (round_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def calibration_rounds(self) -> builtins.list[dict]:
        with self.lock:
            return [json.loads(r[0]) for r in self._execute(self.sql["calibration_rounds"]).fetchall()]

    def delete_calibration_round(self, round_id: str):
        """Remove one round's row. The caller decides whether the round may go; this only removes it."""
        with self.lock:
            self.confirm_controller()
            self._execute(self.sql["delete_calibration_round"], (round_id,))

    @staticmethod
    def _assemble(run: dict, version: int, events: list[dict]) -> dict:
        """A run as its callers know it: the stored body with its version and its events in sequence. A row written
        before events had their own table still carries them in its body; those are read until the next save moves them."""
        run["version"] = version
        if events or "events" not in run:
            run["events"] = events
        return run

    def get(self, run_id: str) -> dict:
        with self.lock:
            row = self._execute(self.sql["run"], (run_id,)).fetchone()
            if not row:
                raise RunNotFound(run_id)
            events = [json.loads(r[0]) for r in self._execute(self.sql["events"], (run_id,)).fetchall()]
        return self._assemble(json.loads(row[0]), row[1], events)

    def events_after(self, run_id: str, seq: int) -> list[dict]:
        """The run's events with a sequence number above seq, in order: what a progress stream still has to send."""
        with self.lock:
            if not self._execute(self.sql["run"], (run_id,)).fetchone():
                raise RunNotFound(run_id)
            rows = self._execute(self.sql["events_after"], (run_id, seq)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def list(self) -> list[dict]:
        """Every run, whole; the engine's startup recovery saves them back, so their events come along."""
        with self.lock:
            rows = self._execute(self.sql["runs"]).fetchall()
            events: dict[str, list] = {}
            for run_id, payload in self._execute(self.sql["all_events"]).fetchall():
                events.setdefault(run_id, []).append(json.loads(payload))
        runs = [(json.loads(payload), version) for payload, version in rows]
        return [self._assemble(run, version, events.get(run["id"], [])) for run, version in runs]

    def summary(self, run_id: str) -> dict:
        """One run's inventory entry: its status and sizes, without its events or records."""
        with self.lock:
            row = self._execute(self.sql["run"], (run_id,)).fetchone()
        if not row:
            raise RunNotFound(run_id)
        run = json.loads(row[0])
        return {key: run.get(key) for key in SUMMARY_FIELDS}

    def summaries(self) -> builtins.list[dict]:
        """The inventory of runs: what a list shows, without events, findings, cases or evidence records."""
        with self.lock:
            rows = self._execute(self.sql["runs"]).fetchall()
        return [{key: run.get(key) for key in SUMMARY_FIELDS} for run in (json.loads(r[0]) for r in rows)]

    def job(self, run_id: str, case: dict) -> str:
        job_id = str(uuid.uuid4())
        payload = {"case_hash": case["hash"], "side_effects": case.get("side_effects",False), "created_at":now(), "attempt":1}
        self.confirm_controller()
        with self.lock:
            self._execute(self.sql["insert_job"], (job_id,run_id,case["id"],"prepared",json.dumps(payload)))
        return job_id

    def update_job(self, job_id: str, status: str, payload: dict):
        # A job marked sent comes before its request: only the controller may journal one.
        self.confirm_controller()
        with self.lock:
            if status != "sent" or self._execute(self.sql["update_job"], (status,json.dumps(payload),job_id)).rowcount != 1:
                raise RunConflict("Job is missing, closed or does not match this run and case")

    def _finish_open_job(self, job_id, record, run_id):
        """Called inside the transaction that advances the run version."""
        key, case_id, payload = record
        args = (payload, job_id, run_id, case_id)
        if key != job_id or self._execute(self.sql["finish_job"], args).rowcount != 1:
            raise RunConflict("Job is missing, closed or does not match this run and case")

    @staticmethod
    def _job_record(execution, run):
        # Freeze the journal entry before a handoff to a thread, alongside the same run snapshot.
        key = execution.get("id")
        matching = [item for item in run.get("executions", []) if item.get("id") == key]
        if matching != [execution]:
            raise RunConflict("Job is missing, closed or does not match this run and case")
        return key, execution.get("case_id"), json.dumps(scrub(execution))

    def finish_job(self, job_id: str, execution: dict, run: dict):
        """Commit the completed execution and aggregate run together; no replay window."""
        # The nesting-aware transaction helper, so a future caller inside another
        # transaction joins it instead of raising on a nested BEGIN.
        with self.transaction():
            self._finish_open_job(job_id, self._job_record(execution, run), run["id"])
            self.save(run)

    async def finish(self, job_id: str, execution: dict, run: dict):
        """finish_job from the event loop: both are serialized here and committed together in a thread."""
        async with self._turn(run["id"]):
            job, text = self._job_record(execution, run), self.snapshot(run)
            await self._outlast(run, self._finish, job_id, job, run, text)

    def _finish(self, job_id: str, job: tuple, copy: dict, text: str) -> int:
        with self.transaction():
            self._finish_open_job(job_id, job, copy["id"])
            return self.write(copy, text)

    def jobs(self, run_id: str):
        with self.lock:
            return [{"id":r[0],"case_id":r[1],"status":r[2],"payload":json.loads(r[3])} for r in self._execute(self.sql["jobs"],(run_id,)).fetchall()]

    def put_evidence(self, run_id: str, producer: str, content: dict) -> dict:
        artifact_id = str(uuid.uuid4())
        body = scrub({"run_id":run_id,"id":artifact_id,"producer":producer,"at":now(),"content":content})
        checksum = digest(body)
        path = self.artifacts / f"{artifact_id}.json"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            json.dump(body,f,ensure_ascii=False,sort_keys=True)
        return {"id":artifact_id,"run_id":run_id,"producer":producer,"sha256":checksum,"filename":path.name}

    def evidence(self, record: dict, run_id: str) -> dict:
        filename = record["filename"]
        if Path(filename).name != filename or not filename.endswith(".json"):
            raise ValueError("Invalid artifact path")
        body = json.loads((self.artifacts / filename).read_text(encoding="utf-8"))
        if body["run_id"] != run_id or record["run_id"] != run_id or digest(body) != record["sha256"]:
            raise ValueError("Evidence integrity or run attribution mismatch")
        return body

    def close(self):
        while self.claims:
            _release(self.claims.pop())
        self.conn.close()
