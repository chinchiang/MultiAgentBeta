"""Unprivileged container worker entry point and loopback HTTP relay.

Runs inside the network-none container (or explicit process_test worker). Holds
no Docker socket, no target credentials and no host control-plane code; all
external HTTP traffic is relayed over the mounted broker socket to the host
supervisor (worker_entry.py).
"""
from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

# Two copies (the worker's claim and the supervisor's record) of a task's bounded responses must fit.
MAX_FRAME = 64 * 1024 * 1024
MAX_BODY = 256 * 1024
# The relay and bundled tool clients wait slightly longer than the supervisor's broker deadline (9s).
RELAY_TIMEOUT = 10


def packed(value):
    return (json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode()


def read_frame(stream, limit=MAX_FRAME):
    raw = stream.readline(limit + 1)
    if not raw or len(raw) > limit or not raw.endswith(b"\n"):
        raise ValueError("Missing or oversized IPC frame")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("Invalid IPC frame")
    return value


def clean_env(extra=None):
    keys = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG", "LC_ALL"}
    result = {k: v for k, v in os.environ.items() if k.upper() in keys}
    if os.name == "posix":
        result["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    result.update({
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "DO_NOT_TRACK": "1",
        "LANGCHAIN_TRACING_V2": "false",
        "LANGSMITH_TRACING": "false",
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
    })
    result.update(extra or {})
    return result


def terminate_tree(proc):
    if proc is None:
        return True
    try:
        if os.name == "nt":
            import ctypes
            job = getattr(proc, "_vibe_job", None)
            if not job:
                return False
            if not ctypes.windll.kernel32.TerminateJobObject(job, 1):
                return False
            ctypes.windll.kernel32.CloseHandle(job)
            proc._vibe_job = None
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except Exception:
        return False
    try:
        proc.wait(timeout=5)
        return True
    except Exception:
        return False


def spawn(argv, **kwargs):
    options = {"creationflags": 0x08000200} if os.name == "nt" else {"start_new_session": True}
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options, **kwargs)  # noqa: S603  (argv is built by the supervisor, never from target text)
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class Basic(ctypes.Structure):
            _fields_ = [("per_process", ctypes.c_longlong), ("per_job", ctypes.c_longlong), ("flags", wintypes.DWORD),
                        ("min_ws", ctypes.c_size_t), ("max_ws", ctypes.c_size_t), ("active", wintypes.DWORD),
                        ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD), ("scheduling", wintypes.DWORD)]

        class Io(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")]

        class Extended(ctypes.Structure):
            _fields_ = [("basic", Basic), ("io", Io), ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                        ("peak_process", ctypes.c_size_t), ("peak_job", ctypes.c_size_t)]

        kernel = ctypes.windll.kernel32
        kernel.CreateJobObjectW.restype = wintypes.HANDLE
        kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        job = kernel.CreateJobObjectW(None, None)
        limits = Extended()
        limits.basic.flags = 0x2000
        if not job or not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)) or not kernel.AssignProcessToJobObject(job, int(proc._handle)):
            if job:
                kernel.CloseHandle(job)
            proc.kill()
            proc.wait(timeout=5)
            raise RuntimeError("Windows test process Job Object could not be assigned")
        proc._vibe_job = job
    return proc


def _relay_server(task):
    """The loopback HTTP relay the worker's tool talks to; every request is forwarded to the supervisor's broker, which decides."""
    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.forward()

        def do_POST(self):
            self.forward()

        do_PUT = do_POST
        do_PATCH = do_POST
        do_DELETE = do_POST
        do_HEAD = do_POST
        do_OPTIONS = do_POST

        def forward(self):
            connection = None
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 64 * 1024 or self.headers.get("Transfer-Encoding"):
                    raise ValueError
                headers = {k: v for k, v in self.headers.items() if k.lower() not in {"host", "content-length", "connection", "accept-encoding", "x-vibe-case", "x-vibe-identity", "x-schemathesis-testcaseid"}}
                if any(k.lower() in {"authorization", "cookie", "proxy-authorization"} for k in headers):
                    raise ValueError
                request = {"broker_token": task["broker_token"], "method": self.command, "path": self.path, "headers": headers,
                           "case_id": self.headers.get("X-Vibe-Case"), "identity": self.headers.get("X-Vibe-Identity"),
                           "body_b64": base64.b64encode(self.rfile.read(length)).decode()}
                if task["broker"].get("unix"):
                    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    connection.settimeout(RELAY_TIMEOUT)
                    connection.connect(task["broker"]["unix"])
                else:
                    connection = socket.create_connection(tuple(task["broker"]["tcp"]), timeout=RELAY_TIMEOUT)
                connection.sendall(packed(request))
                with connection.makefile("rb") as incoming:
                    result = read_frame(incoming)
                if not result.get("ok"):
                    raise ValueError
                response = result["response"]
                body = response["body"].encode()
                self.send_response(response["status_code"])
                self.send_header("Content-Type", response.get("headers", {}).get("Content-Type", "application/json"))
                if response.get("capture_success"):
                    self.send_header("X-Vibe-Capture-Success", "true")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception:
                try:
                    self.send_error(502, "Broker denied request")
                except OSError:
                    pass
            finally:
                if connection:
                    connection.close()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Relay)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _stage_inputs(spec, task, relay):
    """(inputs, out, writable): the read-only inputs checked against the digests the capability was issued for, copied
    to a writable tree with the relay origin filled in."""
    inputs = Path("/inputs" if task["backend"] == "docker" else os.getcwd())
    out = Path("/out" if task["backend"] == "docker" else str(inputs.parent / "out"))
    writable = Path("/tmp/vibeaudit-inputs" if task["backend"] == "docker" else str(inputs.parent / "prepared"))
    writable.mkdir(parents=True, exist_ok=True)
    for path in inputs.rglob("*"):
        if path.is_file() and path.name != "_worker_task.json":
            destination = writable / path.relative_to(inputs)
            destination.parent.mkdir(parents=True, exist_ok=True)
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != spec.get("input_digests", {}).get(path.relative_to(inputs).as_posix()):
                raise ValueError("Worker input changed after capability issuance")
            try:
                raw = raw.decode("utf-8").replace("{relay_origin}", relay).encode()
            except UnicodeDecodeError:
                pass
            destination.write_bytes(raw)
    return inputs, out, writable


def _run_http_case(spec, relay):
    """One sealed case, sent once through the relay by the same adapter the controller uses."""
    import adapters  # type: ignore[import-not-found]
    case = copy.deepcopy(spec["cases"][0])
    cid = case["id"]
    # The controller schedules each repetition as its own task; one task sends the case once.
    case["repetitions"] = 1

    def remap(value):
        identity = value.pop("identity", None)
        headers = value.setdefault("headers", {})
        headers["X-Vibe-Case"] = cid
        if identity:
            headers["X-Vibe-Identity"] = identity

    remap(case)
    for control in case.get("preconditions", []):
        if isinstance(control, dict):
            remap(control)

    async def allowed(**_):
        return None

    return asyncio.run(adapters.execute_case(
        {"mode": "live", "target_url": relay, "relay": True, "allowed_target_ips": ["127.0.0.1"], "auth_profiles": [], "run_id": spec.get("run_id")},
        case,
        cancel_event=asyncio.Event(),
        request_hook=allowed,
    ))


def _run_request_sequence(spec, relay_port):
    """The steps of a request sequence, in order, until one is refused by the supervisor (the relay answers 502)."""
    results = []
    sequence_ok = True
    for step in spec.get("requests", []):
        conn = http.client.HTTPConnection("127.0.0.1", relay_port, timeout=RELAY_TIMEOUT + 2)
        headers = {**step.get("headers", {}), "X-Vibe-Case": step.get("case_id") or spec["cases"][0]["id"]}
        if step.get("identity"):
            headers["X-Vibe-Identity"] = step["identity"]
        body = json.dumps(step["body"]).encode() if step.get("body") is not None else None
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request(step.get("method", "GET"), step["path"], body, headers)
        response = conn.getresponse()
        text = response.read(MAX_BODY + 1).decode()
        conn.close()
        item = {"id": step.get("id"), "status_code": response.status, "body": text, "complete": len(text.encode()) <= MAX_BODY,
                "capture_success": response.getheader("X-Vibe-Capture-Success") == "true"}
        results.append(item)
        # The supervisor stops the sequence at an unmet step and refuses the next request; the relay answers 502.
        if response.status == 502:
            sequence_ok = False
            break
    return {"status": "completed" if sequence_ok and len(results) == len(spec.get("requests", [])) else "inconclusive",
            "observations": results, "requests": len(results), "exit_code": 0, "stdout": "", "stderr": "", "artifacts": {}}


def _run_selftest(spec, task, out):
    """The isolation self-tests: report the namespace, or spawn or sleep so the supervisor's teardown is exercised."""
    action = spec.get("selftest", "echo")
    if action == "spawn_child":
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"], env=clean_env(),
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (out / "child_pid.txt").write_text(str(child.pid))
        time.sleep(120)
    elif action == "sleep":
        time.sleep(float(spec.get("sleep_seconds", 120)))
    result = {"status": "completed", "exit_code": 0,
              "stdout": json.dumps({"pid": os.getpid(), "source_visible": Path("/src").exists(),
                                    "broker_offered": task.get("broker") is not None,
                                    "uid": os.getuid() if hasattr(os, "getuid") else None,
                                    "interfaces": [name for _, name in socket.if_nameindex()]}),
              "stderr": "", "artifacts": {}}
    if action == "forge":
        # A worker that claims fields only its supervisor may set; the supervisor must drop them.
        result.update(deployment_changed=True, work_dir_removed=True, resumed_from_journal=True, simulated=False,
                      isolation="forged", broker_observations=[{"case_id": "forged"}])
    return result


def _run_tool(spec, task, relay, writable, out):
    """A fixed tool command: bounded output capture, bounded artifact collection, no shell."""
    argv = [s.replace("{relay_origin}", relay).replace("/inputs/", str(writable) + os.sep) for s in spec["argv"]]
    if spec.get("tool_id") == "zap" and task["backend"] == "docker":
        argv[0] = "/zap/zap.sh"
    env = clean_env({"VIBEAUDIT_RELAY_ORIGIN": relay, "HOME": "/tmp" if task["backend"] == "docker" else str(writable)})
    if spec.get("tool_id") == "osv":
        env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = "/opt/osv-db"
    proc = spawn(argv, cwd=str(writable), env=env)
    limit = spec.get("max_output_bytes", 256 * 1024)
    captures = [bytearray(), bytearray()]
    exceeded = threading.Event()

    def read_output(stream, dest):
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            available = max(0, limit - len(dest))
            dest.extend(chunk[:available])
            if len(chunk) > available:
                exceeded.set()
                terminate_tree(proc)
                break

    readers = [threading.Thread(target=read_output, args=(stream, dest), daemon=True) for stream, dest in zip((proc.stdout, proc.stderr), captures)]
    for thread in readers:
        thread.start()
    code = proc.wait()
    for thread in readers:
        thread.join(timeout=2)
    artifacts = {}
    total = 0
    for name in spec.get("output_files", []):
        path = out / name
        if path.is_symlink() or not path.is_file() or any(p.is_symlink() for p in path.parents):
            continue
        if path.stat().st_size > limit:
            exceeded.set()
            break
        raw = path.read_bytes()
        total += len(raw)
        if total > limit:
            exceeded.set()
            break
        artifacts[name] = base64.b64encode(raw).decode()
    return {"status": "incomplete" if exceeded.is_set() else "completed", "exit_code": code,
            "stdout": bytes(captures[0]).decode("utf-8", errors="replace"),
            "stderr": bytes(captures[1]).decode("utf-8", errors="replace"),
            "artifacts": artifacts, "output_limit_exceeded": exceeded.is_set()}


def container_worker(task):
    """Runs in an unprivileged network-none namespace (or explicit test process)."""
    spec = task["spec"]
    # An absolute deadline also bounds a worker if its supervisor dies during
    # daemon operations. Exiting container PID 1 ends its entire PID namespace.
    timer = threading.Timer(max(0, task["hard_deadline_unix"] - time.time()), lambda: os._exit(124))
    timer.daemon = True
    timer.start()
    server = _relay_server(task) if task.get("broker") else None
    relay = f"http://127.0.0.1:{server.server_port}" if server else ""
    inputs, out, writable = _stage_inputs(spec, task, relay)
    operation = spec.get("operation", "tool")
    if operation == "http_case":
        result = _run_http_case(spec, relay)
    elif operation == "request_sequence":
        result = _run_request_sequence(spec, server.server_port)
    elif operation == "selftest":
        result = _run_selftest(spec, task, out)
    else:
        result = _run_tool(spec, task, relay, writable, out)
    if server:
        server.shutdown()
        server.server_close()
    sys.stdout.buffer.write(packed(result))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    task_arg = sys.argv[2] if len(sys.argv) >= 3 and sys.argv[1] == "worker" else sys.argv[1]
    container_worker(json.loads(Path(task_arg).read_text(encoding="utf-8")))
