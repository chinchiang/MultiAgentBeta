"""worker_entry.py without Docker: the supervisor's control channel, revocation, broker socket, start-up and cleanup,
and the container-side relay, input staging and tool runner.

Everything here runs in this process or in plain child processes: the Docker daemon is a recorded fake, a worker
container is a python child, and the controller is a pipe. What only a real container can show (network none, the
read-only mounts, the different UID) stays with the Docker integration tests."""
import base64
import hashlib
import http.client
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from vibe_audit import container_worker as worker_module
from vibe_audit import worker_entry as module
from vibe_audit.lease import LeaseError, LeaseStore, canonical_hash
from vibe_audit.worker_entry import (BROKER_FRAME, NotSent, Supervisor, Unusable, clean_env, not_started, packed,
                                     read_frame, terminate_tree, without_host_paths)

posix_only = pytest.mark.skipif(os.name == "nt", reason="needs process groups, Unix sockets or a POSIX shell-free spawn")


# --- scaffolding -----------------------------------------------------------------------------------------------


class FakeSys:
    """The `sys` worker_entry sees: its own stdout (the supervisor's frames) and stdin (the controller's pipe).

    pytest swaps the real sys.stdout when each test starts, so the module's name is replaced instead."""
    def __init__(self):
        self.stdout = SimpleNamespace(buffer=io.BytesIO())
        self.stdin = None

    def __getattr__(self, name):
        return getattr(sys, name)

    def frames(self):
        return [json.loads(line) for line in self.stdout.buffer.getvalue().splitlines()]


@pytest.fixture
def stdout(monkeypatch):
    fake = FakeSys()
    monkeypatch.setattr(module, "sys", fake)
    monkeypatch.setattr(worker_module, "sys", fake)
    return fake


@pytest.fixture
def leases(tmp_path):
    store = LeaseStore(tmp_path / "leases.sqlite3")
    yield store
    store.close()


def make_supervisor(leases, monkeypatch, tmp_path, spec=None, backend="process_test", **task_extra):
    """A real Supervisor over a real lease store: the flat imports the container makes resolve to the package."""
    from vibe_audit import adapters, lease, request_rules
    for name, mod in (("lease", lease), ("adapters", adapters), ("request_rules", request_rules)):
        monkeypatch.setitem(sys.modules, name, mod)
    spec = spec or {"operation": "selftest", "timeout_seconds": 10, "phase": "whitebox"}
    capability = leases.issue(run_id=uuid.uuid4().hex, case_hash="case", threat_hash="threat", manifest_hash="manifest",
                              max_requests=25, ttl_seconds=5, max_seconds=30, operation=spec["operation"],
                              repetition=0, spec_hash=canonical_hash(spec))
    inputs = tmp_path / "inputs"
    inputs.mkdir(exist_ok=True)
    task = {"backend": backend, "spec": spec, "manifest": {"auth_profiles": []},
            "capability": {k: v for k, v in capability.items() if k != "renewal_token"}, "worker_id": "w",
            "database_path": leases.database_path, "database_url": leases.database_url, "broker_token": "tok-1",
            "inputs_dir": str(inputs), "result_file": str(tmp_path / "result.json"), "argv": [sys.executable, "-c", "pass"],
            "container_name": "va-test", "docker_prefix": ["docker"], **task_extra}
    return Supervisor(task)


def lease_is_revoked(leases, supervisor):
    try:
        leases.validate(supervisor.cap, supervisor.worker_id)
    except LeaseError:
        return True
    return False


def child_that_prints(text, code=0):
    return [sys.executable, "-c", f"import sys;sys.stdout.write({text!r});sys.exit({code})"]


GOOD_RESULT = json.dumps({"status": "completed", "exit_code": 0, "stdout": "", "stderr": "", "artifacts": {}})


def stdin_that_blocks():
    """The controller's pipe: open and silent until the test closes its write end."""
    read, write = os.pipe()
    return SimpleNamespace(buffer=os.fdopen(read, "rb")), os.fdopen(write, "wb")


# --- helpers ---------------------------------------------------------------------------------------------------


def test_read_frame_takes_one_json_object_per_line_and_refuses_the_rest():
    assert read_frame(io.BytesIO(b'{"a":1}\n')) == {"a": 1}
    for raw, limit in ((b"", 100), (b'{"a":1}', 100), (b'{"a":"' + b"x" * 50 + b'"}\n', 10), (b"[1]\n", 100)):
        with pytest.raises(ValueError):
            read_frame(io.BytesIO(raw), limit)


def test_packed_is_one_compact_line_and_refuses_non_finite_numbers():
    assert packed({"a": [1, "é"]}) == '{"a":[1,"é"]}\n'.encode()
    with pytest.raises(ValueError):
        packed({"a": float("nan")})


def test_without_host_paths_removes_every_absolute_path():
    text = "mount /home/ops/work/inputs denied; socket C:\\Users\\ops\\docker.sock; relative/x stays"
    cleaned = without_host_paths(text)
    assert "ops" not in cleaned and "home" not in cleaned and cleaned.count("<path>") >= 2
    assert "denied" in cleaned


def test_clean_env_passes_no_secret_and_turns_telemetry_off(monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak-me")
    monkeypatch.setenv("VIBEAUDIT_MODEL_KEY", "leak-me-too")
    env = clean_env({"EXTRA": "1", "HOME": "/work"})
    assert "AWS_SECRET_ACCESS_KEY" not in env and "VIBEAUDIT_MODEL_KEY" not in env
    assert env["EXTRA"] == "1" and env["HOME"] == "/work"
    assert env["DO_NOT_TRACK"] == "1" and env["PYTHONDONTWRITEBYTECODE"] == "1" and env["LANGSMITH_TRACING"] == "false"
    if os.name == "posix":
        assert env["PATH"] == "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class FakeDockerSocket:
    reply = b""
    connected = []

    def __init__(self, *args):
        self.sent = bytearray()

    def settimeout(self, value):
        pass

    def connect(self, address):
        FakeDockerSocket.connected.append(address)

    def sendall(self, data):
        self.sent.extend(data)

    def makefile(self, *args, **kwargs):
        return io.BytesIO(FakeDockerSocket.reply)

    def close(self):
        pass


def http_reply(body, status="200 OK"):
    return f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body


def test_docker_request_talks_to_the_fixed_local_socket_and_bounds_the_answer(monkeypatch):
    monkeypatch.setattr(module, "socket", SimpleNamespace(socket=FakeDockerSocket, AF_UNIX=1, SOCK_STREAM=1))
    FakeDockerSocket.connected = []
    FakeDockerSocket.reply = http_reply(b'{"ApiVersion":"1.47"}')
    assert module._docker_request("GET", "/version", 5) == (200, {"ApiVersion": "1.47"})
    assert FakeDockerSocket.connected == ["/var/run/docker.sock"]
    FakeDockerSocket.reply = http_reply(b"", "204 No Content")
    assert module._docker_request("POST", "/x", 5) == (204, None)
    FakeDockerSocket.reply = http_reply(b"x" * (1024 * 1024 + 1))
    with pytest.raises(ValueError, match="exceeded its bound"):
        module._docker_request("GET", "/big", 5)


@posix_only
def test_terminate_tree_kills_descendants_that_would_outlive_their_leader():
    code = ("import subprocess,sys,time;c=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);"
            "print(c.pid,flush=True);time.sleep(60)")
    proc = module.spawn([sys.executable, "-c", code])
    grandchild = int(proc.stdout.readline())
    assert terminate_tree(proc) is True and proc.poll() is not None
    for _ in range(50):
        try:
            os.kill(grandchild, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        pytest.fail("the grandchild outlived its process group")


@posix_only
def test_terminate_tree_accepts_a_leader_that_already_exited_and_nothing_at_all():
    assert terminate_tree(None) is True
    proc = module.spawn([sys.executable, "-c", "pass"])
    proc.wait(timeout=10)
    assert terminate_tree(proc) is True


@posix_only
def test_terminate_tree_reports_a_kill_or_wait_that_failed(monkeypatch):
    class Proc:
        pid = 1

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("x", 1)

    monkeypatch.setattr(module.os, "name", "posix")
    monkeypatch.setattr(module.os, "killpg", lambda *a: (_ for _ in ()).throw(PermissionError()), raising=False)
    assert terminate_tree(Proc()) is False
    monkeypatch.setattr(module.os, "killpg", lambda *a: None, raising=False)
    assert terminate_tree(Proc()) is False


# --- supervisor: construction, control channel, revocation -------------------------------------------------------


def test_a_task_whose_spec_differs_from_the_capability_binding_never_claims(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    task = dict(supervisor.task, spec={**supervisor.spec, "timeout_seconds": 11})
    with pytest.raises(ValueError, match="specification hash mismatch"):
        Supervisor(task)
    supervisor.lease.close()


def test_emit_writes_one_frame_and_notes_a_controller_that_went_away(leases, monkeypatch, tmp_path, stdout):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    supervisor.emit({"kind": "started"})
    assert stdout.frames() == [{"kind": "started"}]
    assert supervisor.controller_alive is True

    class Broken:
        class buffer:
            @staticmethod
            def write(data):
                raise BrokenPipeError

    stdout.stdout = Broken
    supervisor.emit({"kind": "result"})
    assert supervisor.controller_alive is False


def frames_on_stdin(fake, *messages):
    fake.stdin = SimpleNamespace(buffer=io.BytesIO(b"".join(packed(m) for m in messages)))


def test_the_controller_pipe_carries_heartbeats_and_grants_and_closing_it_revokes(leases, monkeypatch, tmp_path, stdout):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    granted, refused = [threading.Event(), None], [threading.Event(), None]
    supervisor.grants = {"r1": granted, "r2": refused}
    supervisor.last_heartbeat = -1
    frames_on_stdin(stdout, {"kind": "heartbeat"}, {"kind": "grant", "request_id": "r1", "allow": True},
                    {"kind": "grant", "request_id": "r2", "allow": "yes"}, {"kind": "grant", "request_id": "none", "allow": True})
    supervisor.read_controller()
    assert supervisor.last_heartbeat > 0
    assert granted[0].is_set() and granted[1] is True
    assert refused[0].is_set() and refused[1] is False, "only the boolean true grants a request"
    assert supervisor.controller_alive is False and supervisor.reason == "Controller pipe closed"
    assert supervisor.revoked.is_set() and lease_is_revoked(leases, supervisor)


def test_a_cancel_frame_revokes_with_its_own_reason(leases, monkeypatch, tmp_path, stdout):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    frames_on_stdin(stdout, {"kind": "cancel"}, {"kind": "heartbeat"})
    supervisor.read_controller()
    assert supervisor.reason == "Controller cancelled task"
    assert supervisor.lifecycle == ["network_revoked"]


def test_revoking_closes_open_sockets_wakes_waiting_requests_and_happens_once(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    mine, theirs = socket.socketpair()
    supervisor.sockets.add(mine)
    waiting = [threading.Event(), False]
    supervisor.grants["r"] = waiting
    supervisor.revoke_network("first reason")
    supervisor.revoke_network("second reason")
    assert supervisor.reason == "first reason" and supervisor.lifecycle == ["network_revoked"]
    assert waiting[0].is_set() and supervisor.sockets == set()
    assert theirs.recv(1) == b"", "the peer sees the connection end"
    theirs.close()
    assert lease_is_revoked(leases, supervisor)


def test_revoking_without_the_lease_leaves_durable_authority_to_the_caller(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    supervisor.revoke_network("worker completed", revoke_lease=False)
    assert supervisor.revoked.is_set() and not lease_is_revoked(leases, supervisor)


def test_a_lease_store_that_fails_while_revoking_does_not_stop_the_revocation(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    supervisor.lease = SimpleNamespace(revoke=lambda *a: (_ for _ in ()).throw(RuntimeError("database is locked")))
    supervisor.revoke_network("controller gone")
    assert supervisor.revoked.is_set()


def test_the_guardian_revokes_for_a_dead_controller_a_stale_heartbeat_or_a_revoked_lease(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    supervisor.controller_alive = False
    supervisor.guardian()
    assert supervisor.reason == "Controller lease expired or durable authority unavailable"

    stale = make_supervisor(leases, monkeypatch, tmp_path, spec={"operation": "selftest", "timeout_seconds": 9, "phase": "whitebox"})
    stale.last_heartbeat = time.monotonic() - 100
    stale.guardian()
    assert stale.revoked.is_set() and stale.reason.startswith("Controller lease expired")

    revoked = make_supervisor(leases, monkeypatch, tmp_path, spec={"operation": "selftest", "timeout_seconds": 8, "phase": "whitebox"})
    leases.revoke(revoked.cap["id"], "operator")
    revoked.guardian()
    assert revoked.reason == "Controller lease expired or durable authority unavailable"


def test_docker_control_sends_only_the_three_known_calls_for_its_own_container(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    calls = []
    answers = iter([204, 200, 404, 500])
    monkeypatch.setattr(module, "docker_api", lambda method, path, timeout=5: (calls.append((method, path)), (next(answers), None))[1])
    assert supervisor.docker_control("kill", "va-test") is True
    assert supervisor.docker_control("wait", "va-test") is True
    assert supervisor.docker_control("rm", "--force", "va-test") is True
    assert supervisor.docker_control("rm", "--force", "va-test") is False
    assert calls == [("POST", "/containers/va-test/kill?signal=SIGKILL"),
                     ("POST", "/containers/va-test/wait?condition=not-running"),
                     ("DELETE", "/containers/va-test?force=true&v=true"),
                     ("DELETE", "/containers/va-test?force=true&v=true")]
    before = len(calls)
    assert supervisor.docker_control("kill", "another-container") is False
    assert supervisor.docker_control("exec", "va-test") is False
    assert len(calls) == before, "an unknown call, or another container's name, never reaches Docker"


def test_docker_control_is_false_when_docker_cannot_be_asked(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    monkeypatch.setattr(module, "docker_api", lambda *a, **k: (_ for _ in ()).throw(OSError("no daemon")))
    assert supervisor.docker_control("kill", "va-test") is False


# --- supervisor: the broker socket -------------------------------------------------------------------------------


def ask_broker(connect, request):
    connection = connect()
    connection.sendall(request if isinstance(request, bytes) else packed(request))
    with connection.makefile("rb") as incoming:
        answer = read_frame(incoming)
    connection.close()
    return answer


def test_the_tcp_broker_relays_what_the_supervisor_decides_and_hides_why_it_refused(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    seen = []

    def decide(request):
        seen.append(request)
        if request.get("refuse"):
            raise ValueError("the real reason must not travel")
        return {"status_code": 200, "body": "ok"}

    monkeypatch.setattr(supervisor, "broker_request", decide)
    endpoint = supervisor.start_broker()
    try:
        host, port = endpoint["tcp"]
        assert host == "127.0.0.1"
        connect = lambda: socket.create_connection((host, port), timeout=5)
        assert ask_broker(connect, {"path": "/x"}) == {"ok": True, "response": {"status_code": 200, "body": "ok"}}
        refused = ask_broker(connect, {"refuse": True})
        assert refused == {"ok": False, "reason": "Broker denied request or result is unknown"}
        assert "real reason" not in json.dumps(refused)
        oversized = ask_broker(connect, b'{"x":"' + b"a" * (BROKER_FRAME + 10) + b'"}\n')
        assert oversized["ok"] is False and len(seen) == 2, "an oversized frame never reaches the decision"
    finally:
        supervisor.server.shutdown()
        supervisor.server.server_close()


@posix_only
def test_the_container_broker_is_a_unix_socket_the_other_uid_can_reach(leases, monkeypatch, tmp_path):
    broker_dir = Path(tempfile.mkdtemp(prefix="vab-", dir="/tmp"))
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, backend="docker", broker_dir=str(broker_dir))
    monkeypatch.setattr(supervisor, "broker_request", lambda request: {"status_code": 204, "body": ""})
    endpoint = supervisor.start_broker()
    try:
        assert endpoint == {"unix": "/broker/broker.sock"}
        path = broker_dir / "broker.sock"
        assert stat.S_IMODE(path.stat().st_mode) == 0o666

        def connect():
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.settimeout(5)
            connection.connect(str(path))
            return connection

        assert ask_broker(connect, {"path": "/x"})["ok"] is True
    finally:
        supervisor.server.shutdown()
        supervisor.server.server_close()
        for leftover in broker_dir.iterdir():
            leftover.unlink()
        broker_dir.rmdir()


def test_a_request_queued_behind_a_slow_one_gives_up_instead_of_going_out_late(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    monkeypatch.setattr(module, "BROKER_DEADLINE", 0.2)
    with supervisor.dispatch_lock:
        with pytest.raises(ValueError, match="Broker is busy"):
            supervisor.broker_request({})
    assert supervisor.dispatch_lock.acquire(blocking=False), "the failed request left the lock alone"


def wire_broker(supervisor, monkeypatch, *, allow=True, method="GET", step=None, outcome=None):
    """The request reaches the decision with a fixed shape; the controller answers at once; forward does `outcome`.
    The step says whether it reads as allowed_request's plan does: a GET is a read unless the step says otherwise."""
    step = {"read_only": method in {"GET", "HEAD", "OPTIONS"}, **(step or {})}
    monkeypatch.setattr(supervisor, "allowed_request", lambda request: ("case-1", step, method, "/api/x", {}, b"", []))

    def emit(frame):
        pending = supervisor.grants[frame["request_id"]]
        pending[1] = allow
        pending[0].set()

    monkeypatch.setattr(supervisor, "emit", emit)

    def forward(*args):
        if isinstance(outcome, Exception):
            raise outcome
        return dict(outcome)

    monkeypatch.setattr(supervisor, "forward", forward)
    return {"broker_token": "tok-1"}


def test_the_broker_refuses_a_wrong_token_a_revoked_task_and_a_controller_that_says_no(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    request = wire_broker(supervisor, monkeypatch, outcome={"status_code": 200, "body": "", "peer_ip": "127.0.0.1"})
    with pytest.raises(ValueError, match="Broker authority unavailable"):
        supervisor.broker_request({**request, "broker_token": "wrong"})
    denied = make_supervisor(leases, monkeypatch, tmp_path, spec={"operation": "selftest", "timeout_seconds": 7, "phase": "whitebox"})
    request = wire_broker(denied, monkeypatch, allow=False, outcome={})
    with pytest.raises(ValueError, match="Controller denied request"):
        denied.broker_request(request)
    assert denied.broker_observations == [] and denied.grants == {}
    supervisor.revoke_network("stop")
    with pytest.raises(ValueError, match="Broker authority unavailable"):
        supervisor.broker_request({"broker_token": "tok-1"})


def test_a_request_that_never_left_is_a_known_outcome_and_stops_a_sequence(leases, monkeypatch, tmp_path):
    spec = {"operation": "request_sequence", "timeout_seconds": 9, "phase": "blackbox", "requests": [{"path": "/a"}], "cases": [{"id": "c"}]}
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, spec=spec)
    request = wire_broker(supervisor, monkeypatch, method="POST", outcome=NotSent("Egress revoked before the request was sent"))
    with pytest.raises(NotSent):
        supervisor.broker_request(request)
    assert supervisor.unknown_dispatch is False and supervisor.sequence_stopped is True
    assert supervisor.revoked.is_set() is False, "a request that never left costs the task nothing else"
    [seen] = supervisor.broker_observations
    assert seen["complete"] is False and seen["denied"] == "Egress revoked before the request was sent"


def test_an_unreadable_answer_to_a_read_is_known_but_to_a_write_it_is_not(leases, monkeypatch, tmp_path):
    read = make_supervisor(leases, monkeypatch, tmp_path)
    request = wire_broker(read, monkeypatch, method="GET", outcome=Unusable("Target answered with a redirect", 302))
    with pytest.raises(Unusable):
        read.broker_request(request)
    assert read.unknown_dispatch is False and read.broker_observations[0]["status_code"] == 302
    assert read.sequence_stopped is False, "a task that chooses its own requests has no sequence to stop"

    write = make_supervisor(leases, monkeypatch, tmp_path, spec={"operation": "selftest", "timeout_seconds": 6, "phase": "whitebox"})
    request = wire_broker(write, monkeypatch, method="POST", outcome=Unusable("Response size denied"))
    with pytest.raises(Unusable):
        write.broker_request(request)
    assert write.unknown_dispatch is True and write.revoked.is_set()
    assert write.reason == "Dispatched request has an unknown or invalid result"
    assert lease_is_revoked(leases, write)


def test_a_deployment_change_stops_the_task_but_keeps_the_known_outcome(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    request = wire_broker(supervisor, monkeypatch, outcome=Unusable("Deployment identity changed or was not present"))
    supervisor.policy_blocked = "Deployment identity changed or was not present"
    with pytest.raises(Unusable):
        supervisor.broker_request(request)
    assert supervisor.revoked.is_set() and supervisor.reason == supervisor.policy_blocked
    assert supervisor.unknown_dispatch is False
    assert not lease_is_revoked(leases, supervisor), "the egress stops; the lease is left to the result's own revoke"


def test_a_failure_nobody_can_classify_revokes_with_the_policy_reason_when_there_is_one(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    request = wire_broker(supervisor, monkeypatch, outcome=RuntimeError("boom"))
    supervisor.policy_blocked = "Deployment identity changed or was not present"
    with pytest.raises(RuntimeError):
        supervisor.broker_request(request)
    assert supervisor.unknown_dispatch is True and supervisor.reason == supervisor.policy_blocked


def test_a_session_value_the_target_hands_back_is_kept_and_never_shown_to_the_worker(leases, monkeypatch, tmp_path):
    spec = {"operation": "request_sequence", "timeout_seconds": 9, "phase": "blackbox", "requests": [{"path": "/login"}], "cases": [{"id": "c"}]}
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, spec=spec)
    step = {"capture_session": {"json_field": "data.token", "slot": "user"}, "expected_status": 200}
    request = wire_broker(supervisor, monkeypatch, method="POST", step=step,
                          outcome={"status_code": 200, "body": '{"data":{"token":"s3cret-session-value"}}', "peer_ip": "127.0.0.1", "headers": {}})
    result = supervisor.broker_request(request)
    assert supervisor.sessions == {("case-1", "user"): "s3cret-session-value"}
    assert result["capture_success"] is True and "s3cret-session-value" not in result["body"]
    assert supervisor.sequence == 1 and supervisor.sequence_stopped is False


def test_a_sequence_step_whose_expectation_is_not_met_ends_the_sequence(leases, monkeypatch, tmp_path):
    spec = {"operation": "request_sequence", "timeout_seconds": 9, "phase": "blackbox", "requests": [{"path": "/a"}], "cases": [{"id": "c"}]}
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, spec=spec)
    request = wire_broker(supervisor, monkeypatch, step={"expected_status": 200, "required_text": ["welcome"]},
                          outcome={"status_code": 403, "body": "nope", "peer_ip": "127.0.0.1", "headers": {}})
    supervisor.broker_request(request)
    assert supervisor.sequence_stopped is True and supervisor.sequence == 0


def sealed_supervisor(leases, monkeypatch, tmp_path, **case_fields):
    """A supervisor for one sealed http_case, so allowed_request runs the real request rules."""
    case = {"id": "c1", "adapter": "http", "method": "POST", "path": "/api/items", "headers": {"X-A": "1"}, "body": {"a": 1, "b": 2},
            "identity": None, "side_effects": True, "repetitions": 1, "preconditions": [], **case_fields}
    manifest = {"target_url": "http://127.0.0.1:1", "allowed_target_ips": ["127.0.0.1"], "auth_profiles": [],
                "allowed_requests": [{"method": "POST", "path": "/api/items"}, {"method": "GET", "path": "/api/me"}]}
    spec = {"operation": "http_case", "timeout_seconds": 9, "phase": "blackbox", "cases": [case]}
    return make_supervisor(leases, monkeypatch, tmp_path, spec=spec, manifest=manifest)


def sealed_request(body=b'{"b":2,"a":1}', **fields):
    return {"method": "POST", "path": "/api/items", "headers": {"x-a": "1"}, "case_id": "c1", "identity": None,
            "body_b64": base64.b64encode(body).decode(), **fields}


def test_a_request_equal_to_the_sealed_one_is_sent_with_the_sealed_spelling_of_its_body(leases, monkeypatch, tmp_path):
    supervisor = sealed_supervisor(leases, monkeypatch, tmp_path)
    case_id, step, method, path, headers, body, secrets = supervisor.allowed_request(sealed_request(headers={"x-a": "1", "accept": "*/*"}))
    assert (case_id, method, path) == ("c1", "POST", "/api/items") and step["id"] == "c1"
    assert body == b'{"a": 1, "b": 2}', "the target gets the sealed body, not the worker's key order"
    assert headers["Content-Type"] == "application/json" and headers["X-A"] == "1"


@pytest.mark.parametrize("change,message", [
    ({"path": "/api/other"}, "outside authorized method/path scope"),
    ({"method": "DELETE"}, "outside authorized method/path scope"),
    ({"case_id": "nope"}, "no bound case"),
    ({"identity": "mallory"}, "does not match the next sealed"),
    ({"headers": {"x-a": "2"}}, "headers differ from the sealed step"),
    ({"headers": {"x-a": "1", "x-evil": "1"}}, "headers outside its sealed step"),
    ({"body_b64": base64.b64encode(b'{"a":1,"b":3}').decode()}, "differs from its sealed case"),
    ({"body_b64": base64.b64encode(b'{"a":1,"a":2,"b":2}').decode()}, "Ambiguous duplicate JSON key"),
    ({"body_b64": ""}, "Sealed request body is missing"),
    ({"body_b64": "not base64 !!"}, "base64"),
])
def test_a_request_that_differs_from_the_sealed_case_in_any_way_is_refused(leases, monkeypatch, tmp_path, change, message):
    supervisor = sealed_supervisor(leases, monkeypatch, tmp_path)
    with pytest.raises(ValueError, match=message):
        supervisor.allowed_request({**sealed_request(), **change})


def test_a_body_is_refused_where_the_sealed_step_has_none_and_where_the_method_cannot_carry_one(leases, monkeypatch, tmp_path):
    reading = sealed_supervisor(leases, monkeypatch, tmp_path, method="GET", path="/api/me", headers={}, body=None, side_effects=False)
    with pytest.raises(ValueError, match="Request body exceeds scope"):
        reading.allowed_request(sealed_request(method="GET", path="/api/me", headers={}, body=b"{}"))
    writing = sealed_supervisor(leases, monkeypatch, tmp_path, body=None)
    with pytest.raises(ValueError, match="no request body"):
        writing.allowed_request(sealed_request(body=b"{}"))


def test_a_captured_session_becomes_a_bearer_token_for_the_target_and_a_secret_for_redaction(leases, monkeypatch, tmp_path):
    supervisor = sealed_supervisor(leases, monkeypatch, tmp_path, identity="session:user", headers={})
    request = sealed_request(identity="session:user", headers={})
    with pytest.raises(ValueError, match="Captured session is unavailable"):
        supervisor.allowed_request(request)
    supervisor.sessions[("c1", "user")] = "captured-token"
    *_, headers, _, secrets = supervisor.allowed_request(request)
    assert headers["Authorization"] == "Bearer captured-token" and "captured-token" in secrets


def test_a_capture_the_target_answered_badly_is_no_session_and_does_not_end_the_request(leases, monkeypatch, tmp_path):
    spec = {"operation": "request_sequence", "timeout_seconds": 9, "phase": "blackbox", "requests": [{"path": "/login"}], "cases": [{"id": "c"}]}
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, spec=spec)
    step = {"capture_session": {"json_field": "data.token", "slot": "user"}}
    request = wire_broker(supervisor, monkeypatch, method="POST", step=step,
                          outcome={"status_code": 200, "body": "<html>not json</html>", "peer_ip": "127.0.0.1", "headers": {}})
    result = supervisor.broker_request(request)
    assert supervisor.sessions == {} and "capture_success" not in result
    assert supervisor.sequence_stopped is True, "a sequence that needed a session stops without one"


def test_an_answer_that_cannot_be_journaled_is_an_unknown_outcome_not_a_silent_success(leases, monkeypatch, tmp_path):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    request = wire_broker(supervisor, monkeypatch, outcome={"status_code": 200, "body": "fine", "peer_ip": "127.0.0.1", "headers": {}})
    monkeypatch.setattr(supervisor.lease, "finish_dispatch", lambda *a: (_ for _ in ()).throw(RuntimeError("database is locked")))
    with pytest.raises(RuntimeError):
        supervisor.broker_request(request)
    assert supervisor.unknown_dispatch is True and supervisor.revoked.is_set()


# --- supervisor: start-up and cleanup ----------------------------------------------------------------------------


def run_supervisor(supervisor, fake):
    """supervisor.run() with the controller's pipe open and silent, as a live controller is between messages."""
    pipe, writer = stdin_that_blocks()
    fake.stdin = pipe
    try:
        supervisor.run()
    finally:
        writer.close()
        pipe.buffer.close()


def final_result(stdout):
    [result] = [f["result"] for f in stdout.frames() if f["kind"] == "result"]
    return result


@posix_only
def test_a_worker_that_finishes_cleanly_returns_its_result_without_the_fields_only_the_supervisor_owns(leases, monkeypatch, tmp_path, stdout):
    forged = json.dumps({"status": "completed", "exit_code": 0, "stdout": "", "stderr": "", "artifacts": {},
                         "isolation": "forged", "simulated": False, "cleanup_confirmed": False, "deployment_changed": True,
                         "work_dir_removed": True, "resumed_from_journal": True})
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, argv=child_that_prints(forged))
    run_supervisor(supervisor, stdout)
    result = final_result(stdout)
    assert result["status"] == "completed" and result["cleanup_confirmed"] is True
    assert result["isolation"] == "process_unisolated_test_only" and result["simulated"] is True
    assert result["deployment_changed"] is False and result["task_id"] == supervisor.cap["task_id"]
    assert "work_dir_removed" not in result and "resumed_from_journal" not in result, "fields only the controller sets are dropped"
    assert result["lifecycle"] == ["worker_started", "network_revoked", "worker_termination_started", "worker_terminated"]
    assert [f["kind"] for f in stdout.frames()] == ["started", "result"]
    assert json.loads(Path(supervisor.task["result_file"]).read_text()) == result
    child_file = Path(supervisor.task["inputs_dir"]) / "_worker_task.json"
    assert stat.S_IMODE(child_file.stat().st_mode) == 0o444
    assert json.loads(child_file.read_text())["broker"] is None, "a white-box worker is offered no broker"
    binding = supervisor.cap["binding"]
    assert leases.finished_result(run_id=binding["run_id"], case_hash="case", threat_hash="threat", manifest_hash="manifest",
                                  operation="selftest", repetition=0, spec_hash=canonical_hash(supervisor.spec))["status"] == "completed"


@posix_only
def test_a_black_box_worker_is_given_the_broker_and_it_is_gone_afterwards(leases, monkeypatch, tmp_path, stdout):
    spec = {"operation": "selftest", "timeout_seconds": 10, "phase": "blackbox"}
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, spec=spec, argv=child_that_prints(GOOD_RESULT))
    run_supervisor(supervisor, stdout)
    given = json.loads((Path(supervisor.task["inputs_dir"]) / "_worker_task.json").read_text())
    assert given["broker"]["tcp"][0] == "127.0.0.1" and given["broker_token"] == "tok-1"
    assert given["backend"] == "process_test" and given["hard_deadline_unix"] > time.time() - 5
    with pytest.raises(OSError):
        socket.create_connection(tuple(given["broker"]["tcp"]), timeout=1)
    assert final_result(stdout)["status"] == "completed"


@posix_only
def test_a_worker_that_exits_badly_is_an_unknown_outcome_and_its_lease_is_revoked(leases, monkeypatch, tmp_path, stdout):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, argv=child_that_prints("", code=3))
    run_supervisor(supervisor, stdout)
    result = final_result(stdout)
    assert result["status"] == "outcome_unknown" and result["reason"] == "Worker exited without a valid result"
    assert result["cleanup_confirmed"] is True and "worker_terminated" in result["lifecycle"]
    assert lease_is_revoked(leases, supervisor)


@posix_only
def test_a_worker_that_outlives_its_time_limit_is_stopped(leases, monkeypatch, tmp_path, stdout):
    spec = {"operation": "selftest", "timeout_seconds": 1, "phase": "whitebox"}
    sleeper = [sys.executable, "-c", "import time;time.sleep(60)"]
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, spec=spec, argv=sleeper)
    started = time.monotonic()
    run_supervisor(supervisor, stdout)
    assert time.monotonic() - started < 20
    result = final_result(stdout)
    assert result["status"] == "outcome_unknown" and result["reason"] == "Worker exceeded its time limit"
    assert result["cleanup_confirmed"] is True


@posix_only
def test_a_worker_that_floods_its_output_is_stopped_at_the_ipc_limit(leases, monkeypatch, tmp_path, stdout):
    monkeypatch.setattr(module, "MAX_FRAME", 2048)
    flood = [sys.executable, "-c", "import sys,time\nsys.stdout.write('x'*20000);sys.stdout.flush();time.sleep(60)"]
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, argv=flood)
    run_supervisor(supervisor, stdout)
    assert final_result(stdout)["reason"] == "Worker IPC output limit exceeded"


@posix_only
def test_a_result_that_is_not_an_object_is_reported_as_a_supervisor_failure_that_cannot_replay(leases, monkeypatch, tmp_path, stdout):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, argv=child_that_prints("[1]"))
    run_supervisor(supervisor, stdout)
    result = final_result(stdout)
    assert result["status"] == "outcome_unknown" and result["reason"] == "Supervisor failed; task cannot be replayed"
    assert result["error_type"] == "ValueError" and isinstance(result["error_location"], int)
    assert result["cleanup_confirmed"] is False
    assert json.loads(Path(supervisor.task["result_file"]).read_text()) == result
    # The egress was already closed when the worker finished, so revoke_network returns early the second time;
    # the lease is revoked by the failure path itself.
    assert supervisor.revoked.is_set() and lease_is_revoked(leases, supervisor)


def test_a_supervisor_that_cannot_write_the_worker_task_says_nothing_was_started(leases, monkeypatch, tmp_path, stdout):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, inputs_dir=str(tmp_path / "missing"))
    spawned = []
    monkeypatch.setattr(module, "spawn", lambda *a, **k: spawned.append(a))
    run_supervisor(supervisor, stdout)
    assert final_result(stdout) == not_started("Supervisor could not prepare the worker")
    assert spawned == [] and lease_is_revoked(leases, supervisor)


def test_a_lease_gone_before_the_worker_starts_means_no_worker_starts(leases, monkeypatch, tmp_path, stdout):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path)
    spawned = []
    monkeypatch.setattr(module, "spawn", lambda *a, **k: spawned.append(a))
    supervisor.revoke_network("already revoked")
    run_supervisor(supervisor, stdout)
    assert spawned == []
    result = final_result(stdout)
    assert result["status"] == "outcome_unknown" and result["reason"] == "Supervisor failed; task cannot be replayed"


class FakeChild:
    """A process as the supervisor sees it: pipes it reads, a pid, an exit code."""
    def __init__(self, stdout=b"", stderr=b"", code=0, pid=4242, error=b""):
        self.stdout, self.stderr = io.BytesIO(stdout), io.BytesIO(stderr)
        self.returncode, self.pid, self.error = code, pid, error

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def communicate(self, timeout=None):
        return b"", self.error


def docker_supervisor(leases, monkeypatch, tmp_path, children, control):
    """A docker-backend supervisor whose spawns return `children` in order and whose Docker calls are recorded."""
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, backend="docker", argv=["docker", "run", "--name", "va-test", "image"])
    spawned = []
    queue = iter(children)
    monkeypatch.setattr(module, "spawn", lambda argv, **kwargs: (spawned.append(argv), next(queue))[1])
    monkeypatch.setattr(module, "terminate_tree", lambda proc: True)
    calls = []
    monkeypatch.setattr(supervisor, "docker_control", lambda *args: (calls.append(args), control(*args))[1])
    return supervisor, spawned, calls


def test_the_container_is_created_then_started_and_waited_for_then_removed(leases, monkeypatch, tmp_path, stdout):
    supervisor, spawned, calls = docker_supervisor(leases, monkeypatch, tmp_path,
                                                   [FakeChild(), FakeChild(stdout=GOOD_RESULT.encode())], lambda *a: True)
    run_supervisor(supervisor, stdout)
    assert spawned == [["docker", "create", "--name", "va-test", "image"], ["docker", "start", "--attach", "va-test"]]
    assert calls == [("wait", "va-test"), ("rm", "--force", "va-test")], "a worker that completed is not killed"
    result = final_result(stdout)
    assert result["status"] == "completed" and result["isolation"] == "docker_network_none" and result["simulated"] is False
    assert result["cleanup_confirmed"] is True and result["lifecycle"][-1] == "worker_terminated"
    assert stdout.frames()[0] == {"kind": "started", "worker_pid": 4242, "container_name": "va-test"}


def test_a_failed_exit_kills_the_container_before_waiting_for_it(leases, monkeypatch, tmp_path, stdout):
    supervisor, _, calls = docker_supervisor(leases, monkeypatch, tmp_path, [FakeChild(), FakeChild(code=1)], lambda *a: True)
    run_supervisor(supervisor, stdout)
    assert [c[0] for c in calls] == ["kill", "wait", "rm"]
    assert final_result(stdout)["status"] == "outcome_unknown"


def test_a_container_that_cannot_be_removed_is_not_reported_as_stopped(leases, monkeypatch, tmp_path, stdout):
    supervisor, _, calls = docker_supervisor(leases, monkeypatch, tmp_path,
                                             [FakeChild(), FakeChild(stdout=GOOD_RESULT.encode())], lambda *a: a[0] != "rm")
    run_supervisor(supervisor, stdout)
    result = final_result(stdout)
    assert result["status"] == "outcome_unknown" and result["cleanup_confirmed"] is False
    assert result["lifecycle"][-1] == "cleanup_unknown"
    assert result["reason"] == "Worker cleanup could not be confirmed", "the completion note is not a reason to doubt the cleanup"
    assert lease_is_revoked(leases, supervisor)


def test_a_failed_worker_whose_container_also_cannot_be_removed_keeps_the_reason_it_failed_for(leases, monkeypatch, tmp_path, stdout):
    supervisor, _, _ = docker_supervisor(leases, monkeypatch, tmp_path, [FakeChild(), FakeChild(code=1)], lambda *a: a[0] != "rm")
    run_supervisor(supervisor, stdout)
    result = final_result(stdout)
    assert result["cleanup_confirmed"] is False and result["lifecycle"][-1] == "cleanup_unknown"
    assert result["reason"] == "Worker exited without a valid result", "the cleanup message only replaces a completion note"


@posix_only
def test_a_result_that_cannot_be_saved_after_the_task_was_journaled_leaves_the_finished_task_alone(leases, monkeypatch, tmp_path, stdout):
    supervisor = make_supervisor(leases, monkeypatch, tmp_path, argv=child_that_prints(GOOD_RESULT), result_file=str(tmp_path / "no-such-dir" / "result.json"))
    run_supervisor(supervisor, stdout)
    results = [f["result"] for f in stdout.frames() if f["kind"] == "result"]
    assert [r["status"] for r in results] == ["completed", "outcome_unknown"], "the failure follows the result already sent"
    assert results[-1]["reason"] == "Supervisor failed; task cannot be replayed"
    binding = supervisor.cap["binding"]
    journaled = leases.finished_result(run_id=binding["run_id"], case_hash="case", threat_hash="threat", manifest_hash="manifest",
                                       operation="selftest", repetition=0, spec_hash=canonical_hash(supervisor.spec))
    assert journaled is not None and journaled["status"] == "completed", "revoking a finished lease must not turn it into an unknown outcome"


def test_a_create_error_is_reported_without_the_host_paths_in_it(leases, monkeypatch, tmp_path, stdout):
    broken = FakeChild(code=125, error=b"invalid mount config for /home/ops/work/inputs: no such file")
    supervisor, spawned, calls = docker_supervisor(leases, monkeypatch, tmp_path, [broken], lambda *a: True)
    run_supervisor(supervisor, stdout)
    result = final_result(stdout)
    assert result["status"] == "outcome_unknown" and result["error_type"] == "ValueError"
    assert "ops" not in result["startup_diagnostic"] and "<path>" in result["startup_diagnostic"]
    assert len(spawned) == 1, "nothing was started"
    assert [c[0] for c in calls] == ["kill", "rm"], "a half-created container is still removed"
    assert result["cleanup_confirmed"] is False


def test_a_lease_revoked_while_the_container_was_being_created_never_starts_it(leases, monkeypatch, tmp_path, stdout):
    supervisor, spawned, calls = docker_supervisor(leases, monkeypatch, tmp_path, [], lambda *a: True)
    monkeypatch.setattr(module, "spawn", lambda argv, **kw: (spawned.append(argv), supervisor.revoke_network("cancelled during create"), FakeChild())[2])
    run_supervisor(supervisor, stdout)
    assert len(spawned) == 1 and spawned[0][1] == "create", "the container was created but never started"
    result = final_result(stdout)
    assert result["status"] == "outcome_unknown" and result["reason"] == "Supervisor failed; task cannot be replayed"
    assert [c[0] for c in calls] == ["kill", "rm"] and lease_is_revoked(leases, supervisor)


# --- the worker inside the container -----------------------------------------------------------------------------


class FakeBroker:
    """The supervisor's broker as the relay sees it: frames in, `answer(request)` out, on a loopback port."""
    def __init__(self, answer):
        self.requests = []
        outer = self

        class Handler(__import__("socketserver").StreamRequestHandler):
            def handle(self):
                request = read_frame(self.rfile, BROKER_FRAME)
                outer.requests.append(request)
                self.wfile.write(packed(answer(request)))

        class Server(__import__("socketserver").ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.endpoint = {"tcp": ["127.0.0.1", self.server.server_address[1]]}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def ok_answer(status=200, body="hello", headers=None, **extra):
    return lambda request: {"ok": True, "response": {"status_code": status, "body": body, "headers": headers or {}, **extra}}


@pytest.fixture
def relay_for():
    opened = []

    def build(answer):
        broker = FakeBroker(answer)
        server = worker_module._relay_server({"broker_token": "tok-1", "broker": broker.endpoint})
        opened.append((broker, server))
        return broker, server

    yield build
    for broker, server in opened:
        server.shutdown()
        server.server_close()
        broker.close()


def through_relay(server, method="GET", path="/api/x", headers=None, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    connection.request(method, path, body, headers or {})
    response = connection.getresponse()
    data = response.read().decode()
    result = (response.status, data, response)
    connection.close()
    return result


def test_the_relay_forwards_a_request_to_the_broker_and_hands_back_its_answer(relay_for):
    broker, server = relay_for(ok_answer(201, '{"id":1}', {"Content-Type": "text/plain"}, capture_success=True))
    status, body, response = through_relay(server, "POST", "/api/items", {"X-Vibe-Case": "case-1", "X-Vibe-Identity": "alice",
                                                                           "Accept": "application/json"}, b'{"a":1}')
    assert (status, body) == (201, '{"id":1}')
    assert response.getheader("Content-Type") == "text/plain" and response.getheader("X-Vibe-Capture-Success") == "true"
    [seen] = broker.requests
    assert seen["broker_token"] == "tok-1" and seen["method"] == "POST" and seen["path"] == "/api/items"
    assert seen["case_id"] == "case-1" and seen["identity"] == "alice"
    assert base64.b64decode(seen["body_b64"]) == b'{"a":1}'
    assert {k.lower() for k in seen["headers"]} == {"accept"}, "the relay's own and the control headers are not forwarded"


def test_the_relay_gives_the_worker_a_bare_502_for_anything_the_broker_refuses(relay_for):
    broker, server = relay_for(lambda request: {"ok": False, "reason": "Broker denied request or result is unknown"})
    status, body, _ = through_relay(server)
    assert status == 502 and "denied" in body
    assert len(broker.requests) == 1


@pytest.mark.parametrize("headers", [{"Authorization": "Bearer x"}, {"Cookie": "sid=1"}, {"Proxy-Authorization": "x"},
                                     {"Transfer-Encoding": "chunked"}])
def test_the_relay_never_passes_a_credential_or_a_chunked_body_on(relay_for, headers):
    broker, server = relay_for(ok_answer())
    status, _, _ = through_relay(server, "POST", "/x", headers, b"")
    assert status == 502 and broker.requests == []


def test_the_relay_refuses_a_body_over_its_bound_before_reading_it(relay_for):
    broker, server = relay_for(ok_answer())
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    connection.putrequest("POST", "/x")
    connection.putheader("Content-Length", str(64 * 1024 + 1))
    connection.endheaders()
    assert connection.getresponse().status == 502
    connection.close()
    assert broker.requests == []


def test_the_relay_is_a_502_when_the_broker_is_unreachable():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = worker_module._relay_server({"broker_token": "t", "broker": {"tcp": ["127.0.0.1", port]}})
    try:
        assert through_relay(server)[0] == 502
    finally:
        server.shutdown()
        server.server_close()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def test_inputs_are_checked_against_the_digests_issued_then_copied_with_the_relay_origin_filled_in(tmp_path, monkeypatch):
    inputs = tmp_path / "inputs"
    (inputs / "sub").mkdir(parents=True)
    page, binary = b"origin={relay_origin}", bytes([0xFF, 0xFE, 0x00])
    (inputs / "page.txt").write_bytes(page)
    (inputs / "sub" / "blob.bin").write_bytes(binary)
    (inputs / "_worker_task.json").write_text("{}")
    monkeypatch.chdir(inputs)
    spec = {"input_digests": {"page.txt": digest(page), "sub/blob.bin": digest(binary)}}
    got_inputs, out, writable = worker_module._stage_inputs(spec, {"backend": "process_test"}, "http://127.0.0.1:9")
    assert got_inputs == inputs and out == tmp_path / "out" and writable == tmp_path / "prepared"
    assert (writable / "page.txt").read_text() == "origin=http://127.0.0.1:9"
    assert (writable / "sub" / "blob.bin").read_bytes() == binary, "bytes that are not text are copied as they are"
    assert not (writable / "_worker_task.json").exists()


def test_an_input_changed_after_the_capability_was_issued_stops_the_worker(tmp_path, monkeypatch):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    (inputs / "page.txt").write_bytes(b"changed")
    monkeypatch.chdir(inputs)
    with pytest.raises(ValueError, match="changed after capability issuance"):
        worker_module._stage_inputs({"input_digests": {"page.txt": digest(b"original")}}, {"backend": "process_test"}, "http://x")
    with pytest.raises(ValueError, match="changed after capability issuance"):
        worker_module._stage_inputs({}, {"backend": "process_test"}, "http://x")


def test_a_request_sequence_runs_in_order_until_the_supervisor_refuses_a_step(relay_for):
    answers = iter([{"status_code": 200, "body": "one", "headers": {}, "capture_success": True},
                    {"status_code": 200, "body": "two", "headers": {}}])

    def answer(request):
        try:
            return {"ok": True, "response": next(answers)}
        except StopIteration:
            return {"ok": False}

    broker, server = relay_for(answer)
    spec = {"cases": [{"id": "c"}], "requests": [{"id": "step-1", "method": "POST", "path": "/login", "body": {"u": "a"}, "identity": "alice"},
                                                   {"id": "step-2", "path": "/me", "case_id": "other"},
                                                   {"id": "step-3", "path": "/never"}]}
    result = worker_module._run_request_sequence(spec, server.server_port)
    assert result["status"] == "inconclusive" and result["requests"] == 3
    assert [(o["id"], o["status_code"]) for o in result["observations"]] == [("step-1", 200), ("step-2", 200), ("step-3", 502)]
    assert result["observations"][0]["capture_success"] is True and result["observations"][1]["capture_success"] is False
    first, second = broker.requests[0], broker.requests[1]
    assert first["case_id"] == "c" and first["identity"] == "alice" and json.loads(base64.b64decode(first["body_b64"])) == {"u": "a"}
    assert second["case_id"] == "other"


def test_a_request_sequence_that_every_step_answers_is_completed(relay_for):
    _, server = relay_for(ok_answer(200, "fine"))
    result = worker_module._run_request_sequence({"cases": [{"id": "c"}], "requests": [{"id": "s", "path": "/a"}]}, server.server_port)
    assert result["status"] == "completed" and result["requests"] == 1
    empty = worker_module._run_request_sequence({"cases": [{"id": "c"}]}, server.server_port)
    assert empty["status"] == "completed" and empty["requests"] == 0


def test_the_selftest_reports_where_the_worker_runs_and_can_forge_what_the_supervisor_drops(tmp_path):
    task = {"broker": None}
    echo = worker_module._run_selftest({}, task, tmp_path)
    report = json.loads(echo["stdout"])
    assert echo["status"] == "completed" and report["pid"] == os.getpid() and report["broker_offered"] is False
    assert isinstance(report["interfaces"], list)
    forged = worker_module._run_selftest({"selftest": "forge"}, task, tmp_path)
    assert forged["isolation"] == "forged" and forged["simulated"] is False and forged["broker_observations"] == [{"case_id": "forged"}]
    assert worker_module._run_selftest({"selftest": "sleep", "sleep_seconds": 0}, {"broker": {"unix": "/b"}}, tmp_path)["status"] == "completed"
    assert json.loads(worker_module._run_selftest({"selftest": "sleep", "sleep_seconds": 0}, {"broker": {"unix": "/b"}}, tmp_path)["stdout"])["broker_offered"] is True


@posix_only
def test_a_tool_runs_without_a_shell_and_returns_bounded_output_and_artifacts(tmp_path):
    writable, out = tmp_path / "prepared", tmp_path / "out"
    writable.mkdir()
    out.mkdir()
    script = ("import os,sys;print('relay=' + os.environ['VIBEAUDIT_RELAY_ORIGIN']);print('cwd=' + os.getcwd(), file=sys.stderr);"
              f"open({str(out / 'report.json')!r},'w').write('{{\"ok\":true}}')")
    spec = {"argv": [sys.executable, "-c", script, "/inputs/target.yaml"], "output_files": ["report.json", "missing.json"]}
    result = worker_module._run_tool(spec, {"backend": "process_test"}, "http://127.0.0.1:7", writable, out)
    assert result["status"] == "completed" and result["exit_code"] == 0 and result["output_limit_exceeded"] is False
    assert "relay=http://127.0.0.1:7" in result["stdout"] and str(writable) in result["stderr"]
    assert base64.b64decode(result["artifacts"]["report.json"]) == b'{"ok":true}' and "missing.json" not in result["artifacts"]


@posix_only
def test_a_tool_that_floods_its_output_is_cut_off_and_its_symlinked_artifact_ignored(tmp_path):
    writable, out = tmp_path / "prepared", tmp_path / "out"
    writable.mkdir()
    out.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("host secret")
    (out / "link.json").symlink_to(secret)
    flood = "import sys,time;sys.stdout.write('x'*50000);sys.stdout.flush();time.sleep(60)"
    spec = {"argv": [sys.executable, "-c", flood], "max_output_bytes": 1000, "output_files": ["link.json"]}
    result = worker_module._run_tool(spec, {"backend": "process_test"}, "http://127.0.0.1:7", writable, out)
    assert result["status"] == "incomplete" and result["output_limit_exceeded"] is True
    assert len(result["stdout"]) <= 1000 and result["artifacts"] == {}


@posix_only
def test_an_artifact_over_the_limit_marks_the_run_incomplete(tmp_path):
    writable, out = tmp_path / "prepared", tmp_path / "out"
    writable.mkdir()
    out.mkdir()
    (out / "big.json").write_bytes(b"y" * 500)
    spec = {"argv": [sys.executable, "-c", "pass"], "max_output_bytes": 100, "output_files": ["big.json"]}
    result = worker_module._run_tool(spec, {"backend": "process_test"}, "http://x", writable, out)
    assert result["status"] == "incomplete" and result["artifacts"] == {}


class NoTimer:
    def __init__(self, *args, **kwargs):
        self.daemon = False

    def start(self):
        pass


@posix_only
def test_the_container_worker_stages_runs_and_prints_exactly_one_result_frame(tmp_path, monkeypatch, stdout):
    monkeypatch.setattr(threading, "Timer", NoTimer)
    # Without a broker (e.g. whitebox scanner container), no local HTTP relay server is started.
    monkeypatch.setattr(worker_module, "_relay_server", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("relay must not start without broker")))
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    monkeypatch.chdir(inputs)
    task = {"spec": {"operation": "selftest", "input_digests": {}}, "backend": "process_test", "broker": None,
            "broker_token": None, "hard_deadline_unix": time.time() + 3600}
    worker_module.container_worker(task)
    [frame] = stdout.frames()
    assert frame["status"] == "completed" and json.loads(frame["stdout"])["pid"] == os.getpid()


@posix_only
def test_the_container_worker_runs_a_tool_and_a_sequence_through_the_same_entry(tmp_path, monkeypatch, stdout, relay_for):
    monkeypatch.setattr(threading, "Timer", NoTimer)
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    monkeypatch.chdir(inputs)
    broker = FakeBroker(ok_answer(200, "ok"))
    try:
        base = {"backend": "process_test", "broker": broker.endpoint, "broker_token": "tok-1", "hard_deadline_unix": time.time() + 3600}
        worker_module.container_worker({**base, "spec": {"argv": [sys.executable, "-c", "print('tool ran')"]}})
        worker_module.container_worker({**base, "spec": {"operation": "request_sequence", "cases": [{"id": "c"}], "requests": [{"id": "s", "path": "/a"}]}})
    finally:
        broker.close()
    tool, sequence = stdout.frames()
    assert tool["stdout"].strip() == "tool ran" and sequence["status"] == "completed" and sequence["requests"] == 1


def test_not_started_says_nothing_was_sent_and_nothing_needs_cleaning():
    result = not_started("Supervisor could not claim its capability")
    assert result == {"status": "blocked", "reason": "Supervisor could not claim its capability; no worker was started",
                      "cleanup_confirmed": True, "broker_observations": [], "not_started": True}


def test_worker_runtime_mounts_only_minimal_container_modules(tmp_path):
    from vibe_audit.worker_runtime import WorkerRuntime

    rt = WorkerRuntime(tmp_path, backend="process_test", allow_process_test=True)
    try:
        work = rt._work_dir({"sample.txt": b"hi"})
        mounted = sorted(p.name for p in (work / "runtime").iterdir())
        assert mounted == ["adapters.py", "container_worker.py", "request_rules.py", "target_transport.py"]
    finally:
        rt.leases.close()
