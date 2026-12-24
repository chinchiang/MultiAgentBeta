import asyncio
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import pytest
from vibe_audit.lease import canonical_hash,LeaseStore,placeholders
from vibe_audit.worker_runtime import WorkerRuntime,WorkerBlocked,docker_command


def manifest(origin="http://127.0.0.1:1"):
    return {"run_id":uuid.uuid4().hex,"mode":"live","target_url":origin,"allowed_target_ips":["127.0.0.1"],
            "allowed_requests":[{"method":"GET","path":p} for p in ("/fixture","/private","/leak")],"auth_profiles":[],"budget":{"max_requests":10,"max_seconds":30}}


def case(path="/private"):
    value={"id":"case-1","adapter":"http","method":"GET","path":path,"headers":{},"body":None,"identity":None,
           "side_effects":False,"repetitions":1,"preconditions":[{"name":"fixture","method":"GET","path":"/fixture","expected_status":200,"required_text":["TEST-CANARY"]}],
           "oracle":{"kind":"deny_sensitive","forbidden_text":["TEST-CANARY"],"allowed_statuses":[403],"required_observations":["http_response"]},"threat_model_hash":"trusted-threat-hash","source_digest":"snapshot"}
    value["hash"]=canonical_hash(value);return value


@pytest.fixture
def target():
    seen=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            seen.append(self.path)
            body=b"TEST-CANARY" if self.path in {"/fixture","/leak"} else b"Forbidden"
            self.send_response(200 if self.path in {"/fixture","/leak"} else 403)
            self.send_header("X-Deployment","v1" if self.path=="/fixture" else "v2")
            self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    yield f"http://127.0.0.1:{server.server_port}",seen
    server.shutdown();server.server_close();thread.join(timeout=2)


@pytest.fixture
def runtime(tmp_path):
    rt=WorkerRuntime(tmp_path,backend="process_test",allow_process_test=True,ttl_seconds=5)
    yield rt
    rt.leases.close()


async def allow(**kwargs):return None


async def test_each_scheduled_repetition_sends_the_case_once(runtime,target):
    # The engine runs one task per repetition; the worker must not loop over the count again.
    origin,seen=target
    repeated=case();repeated["repetitions"]=3;repeated["hash"]=canonical_hash({k:v for k,v in repeated.items() if k!="hash"})
    for repetition in range(3):
        result=await runtime.run_case(manifest(origin),repeated,cancel_event=asyncio.Event(),request_hook=allow,repetition=repetition)
        assert result["status"]=="pass" and result["requests"]==2,result
    assert seen==["/fixture","/private"]*3


async def test_finished_journal_result_is_reused_not_replayed(runtime,target):
    """A controller crash after the worker finished reuses the paid journaled
    result; the target must not see a replayed request."""
    origin,seen=target
    spec={"operation":"http_case","tool_id":"http_case","cases":[case()],"phase":"blackbox","timeout_seconds":5}
    scope=manifest(origin)
    first=await runtime.execute_tool(dict(spec),manifest=scope,cancel_event=asyncio.Event(),request_hook=allow)
    assert first["status"]=="pass",first
    assert seen==["/fixture","/private"]
    replayed=await runtime.execute_tool(dict(spec),manifest=scope,cancel_event=asyncio.Event(),request_hook=allow)
    assert replayed["status"]=="pass" and replayed.get("resumed_from_journal") is True,replayed
    # The journaled result was enriched before journaling, so the reuse carries
    # the supervisor's isolation, lifecycle and simulated markers.
    assert replayed["isolation"]=="process_unisolated_test_only" and replayed["lifecycle"] and replayed["task_id"] and replayed["simulated"] is True
    # No request reached the target a second time.
    assert seen==["/fixture","/private"]


async def test_sustained_lease_outage_fails_closed_after_three_strikes(tmp_path,monkeypatch):
    """The controller-side three-strike fail-safe must actually fire: three
    consecutive non-LeaseError renewal failures revoke the worker."""
    # A one-second TTL leaves a slow process start (Windows runners) time to claim before the outage begins.
    rt=WorkerRuntime(tmp_path,backend="process_test",allow_process_test=True,ttl_seconds=1.0)
    try:
        real=rt.leases.renew
        # Renewals must keep the capability alive until the supervisor has claimed
        # it: process startup is slower on some platforms, and the sustained
        # outage under test begins once a worker exists, not before it can start.
        def fail_once_claimed(capability,*args,**kwargs):
            with rt.leases.lock:
                row=rt.leases._sql(placeholders("SELECT state FROM worker_leases WHERE id=?",rt.leases.postgres),(capability["id"],)).fetchone()
            if row and row[0]=="active": raise RuntimeError("lease database unavailable")
            return real(capability,*args,**kwargs)
        monkeypatch.setattr(rt.leases,"renew",fail_once_claimed)
        result=await rt.execute_tool({"operation":"selftest","selftest":"spawn_child","timeout_seconds":30},
                                     manifest=manifest(),cancel_event=asyncio.Event(),request_hook=allow)
        assert result["status"]=="outcome_unknown"
        tasks=rt.leases._sql("SELECT state FROM worker_tasks").fetchall()
        assert tasks and {row[0] for row in tasks}=={"outcome_unknown"}
    finally:
        rt.leases.close()


async def test_unfinished_journal_collision_stays_blocked(runtime):
    """A prepared task without a recorded result is never implicitly replayed."""
    c=case()
    spec={"operation":"http_case","tool_id":"http_case","cases":[c],"phase":"blackbox","timeout_seconds":5}
    scope=manifest()
    cap=runtime.leases.issue(run_id=scope["run_id"],case_hash=c["hash"],threat_hash="trusted-threat-hash",
                             manifest_hash=canonical_hash(scope),max_requests=5,ttl_seconds=5,max_seconds=30,
                             operation="http_case",repetition=0,spec_hash=canonical_hash(spec))
    assert runtime.leases.task(cap["task_id"])["state"]=="prepared"
    result=await runtime.execute_tool(dict(spec),manifest=scope,cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="blocked" and "already exists" in result["reason"],result


async def test_real_independent_process_and_broker_preserve_oracle(runtime,target):
    origin,seen=target;scope=manifest(origin);requests=[]
    async def hook(**ctx):requests.append(ctx)
    result=await runtime.run_case(scope,case(),cancel_event=asyncio.Event(),request_hook=hook)
    assert result["status"]=="pass",result
    assert result["isolation"]=="process_unisolated_test_only"
    assert result["worker_status"]=="pass" and {o["recorded_by"] for o in result["observations"]}=={"supervisor"}
    assert result["cleanup_confirmed"] is True
    assert seen==["/fixture","/private"]
    assert [r["path"] for r in requests]==seen
    assert result["lifecycle"].index("network_revoked")<result["lifecycle"].index("worker_termination_started")
    assert runtime.leases.task(result["task_id"])["state"]=="finished"
    assert result["work_dir_removed"] is True
    assert not list(runtime.root.glob("w-*"))
    # The journal holds this exact task finished: the paid result is reused and
    # no request reaches the target a second time. (run_case rebuilds the verdict
    # from supervisor records, so the reuse marker is visible on execute_tool only.)
    again=await runtime.run_case(scope,case(),cancel_event=asyncio.Event(),request_hook=hook)
    assert again["status"]=="pass"
    assert seen==["/fixture","/private"]
    assert not list(runtime.root.glob("w-*"))


async def test_the_supervisor_reaches_a_target_behind_the_private_ca_its_run_trusts(runtime,target,tmp_path):
    import ssl
    # A certificate for 127.0.0.1 that no system trusts: only the run's target_ca_pem can vouch for it.
    cert,key=tmp_path/"cert.pem",tmp_path/"key.pem"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),
                    "-days","1","-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1"],check=True,capture_output=True)
    origin,seen=target
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(certfile=str(cert),keyfile=str(key))
    listener=socket.create_server(("127.0.0.1",0))
    port=listener.getsockname()[1]
    def relay():
        # Terminate TLS and hand each request to the plain target fixture, so it records what arrived.
        while True:
            try:
                raw,_=listener.accept()
            except OSError:
                return
            try:
                with server.wrap_socket(raw,server_side=True) as tls, socket.create_connection(("127.0.0.1",int(origin.rsplit(":",1)[1]))) as plain:
                    request=b""
                    while b"\r\n\r\n" not in request:
                        chunk=tls.recv(65536)
                        if not chunk:
                            break
                        request+=chunk
                    plain.sendall(request)
                    while chunk:=plain.recv(65536):
                        tls.sendall(chunk)
            except (OSError,ssl.SSLError):
                continue
    thread=threading.Thread(target=relay,daemon=True);thread.start()
    try:
        scope={**manifest(f"https://127.0.0.1:{port}"),"target_ca_pem":cert.read_text()}
        result=await runtime.run_case(scope,case(),cancel_event=asyncio.Event(),request_hook=allow)
        # The CA reaches the supervisor that sends the requests: they arrive, rather than being refused as untrusted.
        assert (result["status"],seen)==("pass",["/fixture","/private"]),(result.get("reason"),result.get("worker_reason"),result.get("observations"))
    finally:
        listener.close();thread.join(timeout=2)


async def test_broker_rejects_unscoped_positive_control_without_target_io(runtime,target):
    origin,seen=target;scope=manifest(origin);scope["allowed_requests"]=[{"method":"GET","path":"/private"}]
    result=await runtime.run_case(scope,case(),cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]!="pass"
    assert seen==[]


async def test_controller_denial_prevents_real_dispatch(runtime,target):
    origin,seen=target
    async def deny(**_):raise RuntimeError("Budget denied")
    result=await runtime.run_case(manifest(origin),case(),cancel_event=asyncio.Event(),request_hook=deny)
    assert result["status"]!="pass" and seen==[]


@pytest.fixture
def awkward_target():
    """Answers the broker cannot relay: a redirect, a non-UTF-8 body and a HEAD with Content-Length."""
    seen=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def answer(self,status,body,head=False,**headers):
            seen.append((self.command,self.path))
            self.send_response(status)
            for name,value in headers.items():self.send_header(name,value)
            self.send_header("Content-Length",str(len(body)));self.end_headers()
            if not head:self.wfile.write(body)
        def do_GET(self):
            if self.path=="/fixture":self.answer(200,b"TEST-CANARY")
            elif self.path=="/redirect":self.answer(302,b"",Location="/login")
            elif self.path=="/latin":self.answer(403,b"\xe9chec")
            else:self.answer(403,b"Forbidden")
        def do_HEAD(self):self.answer(200,b"TEST-CANARY",head=True)
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length","0")))
            self.answer(302,b"",Location="/done")
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    yield f"http://127.0.0.1:{server.server_port}",seen
    server.shutdown();server.server_close();thread.join(timeout=2)


def scoped(origin,*requests):
    scope=manifest(origin);scope["allowed_requests"]=[{"method":m,"path":p} for m,p in [("GET","/fixture"),*requests]]
    return scope


def sealed_case(**fields):
    value=case();value.update(fields);value["hash"]=canonical_hash({k:v for k,v in value.items() if k!="hash"})
    return value


@pytest.mark.parametrize("path",["/redirect","/latin"])
async def test_unrelayable_answer_to_a_read_only_case_is_known_not_unknown(runtime,awkward_target,path):
    # A 302 to a login page is a common denial: it must end this case, not the whole live run.
    origin,seen=awkward_target
    result=await runtime.run_case(scoped(origin,("GET",path)),sealed_case(path=path),cancel_event=asyncio.Event(),request_hook=allow)
    # A rare Windows CI failure ends as outcome_unknown before any request; a str message is printed whole (pytest shortens
    # a dict), so the supervisor's reason tells a worker that exited early from a lease that lapsed before the first dispatch.
    detail=(f"status={result['status']!r} reason={result.get('reason')!r} worker_reason={result.get('worker_reason')!r} "
            f"lifecycle={result.get('lifecycle')!r} cleanup_confirmed={result.get('cleanup_confirmed')!r} seen={seen!r}")
    assert result["status"] in {"inconclusive","blocked"} and result["cleanup_confirmed"] is True,detail
    assert seen==[("GET","/fixture"),("GET",path)]
    denied=[row for row in result["broker_observations"] if row["path"]==path]
    assert denied and denied[0]["complete"] is False and denied[0]["denied"]
    assert runtime.leases.task(result["task_id"])["state"]=="finished"


async def test_head_answer_has_no_body_whatever_its_content_length(runtime,awkward_target):
    origin,seen=awkward_target
    steps=[{"id":"head","method":"HEAD","path":"/fixture","expected_status":200}]
    scope=scoped(origin,("HEAD","/fixture"))
    head_case=sealed_case(method="HEAD",path="/fixture",preconditions=[])
    result=await runtime.execute_tool({"operation":"request_sequence","cases":[head_case],"requests":steps,"timeout_seconds":30},manifest=scope,cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="completed",result
    assert [(row["status_code"],row["body"]) for row in result["observations"]]==[(200,"")]


async def test_refused_connection_sends_nothing_and_ends_only_the_case(runtime):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1",0));port=probe.getsockname()[1]
    result=await runtime.run_case(manifest(f"http://127.0.0.1:{port}"),case(),cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="inconclusive" and result["cleanup_confirmed"] is True,result
    assert result["broker_observations"][0]["denied"].startswith("Target connection failed")


async def test_unsafe_request_answered_by_redirect_stays_outcome_unknown(runtime,awkward_target):
    origin,seen=awkward_target
    steps=[{"id":"change","method":"POST","path":"/orders","body":{},"expected_status":200}]
    post_case=sealed_case(method="POST",path="/orders",body={},preconditions=[],side_effects=True)
    result=await runtime.execute_tool({"operation":"request_sequence","cases":[post_case],"requests":steps,"timeout_seconds":30},manifest=scoped(origin,("POST","/orders")),cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="outcome_unknown",result
    assert seen==[("POST","/orders")]


async def test_a_get_the_case_declares_side_effects_of_stays_outcome_unknown_in_a_sequence(runtime,awkward_target):
    # A sequence step carries no side_effects of its own; the plan's read_only, which counts the case's claim, decides.
    origin,seen=awkward_target
    steps=[{"id":"purge","method":"GET","path":"/redirect","expected_status":200}]
    purge_case=sealed_case(method="GET",path="/redirect",preconditions=[],side_effects=True)
    result=await runtime.execute_tool({"operation":"request_sequence","cases":[purge_case],"requests":steps,"timeout_seconds":30},manifest=scoped(origin,("GET","/redirect")),cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="outcome_unknown",result
    assert seen==[("GET","/redirect")]
    # The same GET without the claim is a read: the redirect is a known answer that ends only the sequence.
    seen.clear()
    read_case=sealed_case(method="GET",path="/redirect",preconditions=[])
    result=await runtime.execute_tool({"operation":"request_sequence","cases":[read_case],"requests":steps,"timeout_seconds":30},manifest=scoped(origin,("GET","/redirect")),cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]!="outcome_unknown" and result["cleanup_confirmed"] is True,result


async def test_unmet_sequence_prerequisite_ends_the_sequence_with_a_known_answer(runtime,target):
    origin,seen=target
    steps=[{"id":"control","method":"GET","path":"/private","expected_status":200},
           {"id":"main","method":"GET","path":"/leak","expected_status":403}]
    result=await runtime.execute_tool({"operation":"request_sequence","cases":[case()],"requests":steps,"timeout_seconds":30},manifest=manifest(origin),cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="inconclusive" and result["cleanup_confirmed"] is True,result
    assert seen==["/private"]
    assert [(row["id"],row["status_code"]) for row in result["observations"]]==[("control",403)]


async def test_deployment_change_revokes_before_later_requests(runtime,target):
    origin,seen=target;scope=manifest(origin)
    scope.update(deployment_header="X-Deployment",deployment_id="v1")
    steps=[{"id":"control","method":"GET","path":"/fixture","expected_status":200,"required_text":["TEST-CANARY"]},
           {"id":"main","method":"GET","path":"/private","expected_status":403},
           {"id":"later","method":"GET","path":"/leak","expected_status":200}]
    result=await runtime.execute_tool({"operation":"request_sequence","cases":[case()],"requests":steps,"timeout_seconds":30},manifest=scope,cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="blocked" and result["deployment_changed"] is True,result
    assert seen==["/fixture","/private"]


async def test_broker_and_controller_redact_every_configured_credential(runtime,monkeypatch):
    alice,bob,model="alice-"+"a"*20,"bob-"+"b"*20,'model-"quoted"-'+"m"*12
    for key,value in [("VIBEAUDIT_TEST_ALICE",alice),("VIBEAUDIT_TEST_BOB",bob),("VIBEAUDIT_TEST_MODEL",model)]:
        monkeypatch.setenv(key,value)
    reflected=json.dumps({"bob":bob,"model":model}).encode()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            body=b"TEST-CANARY" if self.path=="/fixture" else reflected
            self.send_response(200 if self.path=="/fixture" else 403)
            self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        scope=manifest(f"http://127.0.0.1:{server.server_port}")
        monkeypatch.setenv("VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS",",".join(f"{k}={scope['target_url']}" for k in ("VIBEAUDIT_TEST_ALICE","VIBEAUDIT_TEST_BOB")))
        scope["auth_profiles"]=[{"id":"alice","credential_env":"VIBEAUDIT_TEST_ALICE"},{"id":"bob","credential_env":"VIBEAUDIT_TEST_BOB"}]
        scope["models"]=[{"id":"reviewer-a","credential_env":"VIBEAUDIT_TEST_MODEL"}]
        value=case();value.pop("hash");value["identity"]="alice";value["hash"]=canonical_hash(value)
        result=await runtime.run_case(scope,value,cancel_event=asyncio.Event(),request_hook=allow)
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)
    assert result["status"]=="pass",result
    dump=json.dumps(result)
    assert not [s for s in (alice,bob,model,json.dumps(model)[1:-1]) if s in dump]
    # The broker hashed what it handed to the sandboxed tool: Bob's token was already gone, the model key
    # (which the supervisor never holds) is removed by the controller.
    row=next(r for r in result["broker_observations"] if r["path"]=="/private")
    brokered=reflected.decode().replace(bob,"[REDACTED_CREDENTIAL]")
    assert row["body_sha256"]==hashlib.sha256(brokered.encode()).hexdigest()


async def test_the_supervisor_result_left_on_disk_holds_no_credential(runtime,monkeypatch):
    # A work tree whose cleanup was never confirmed stays on disk for the operator, and the supervisor's record of the
    # task with it; that copy is redacted as the run's own is, including a session the supervisor captured.
    import vibe_audit.worker_runtime as module
    alice,bob,model="alice-"+"a"*20,"bob-"+"b"*20,"model-"+"m"*20
    for key,value in [("VIBEAUDIT_TEST_ALICE",alice),("VIBEAUDIT_TEST_BOB",bob),("VIBEAUDIT_TEST_MODEL",model)]:
        monkeypatch.setenv(key,value)
    reflected=json.dumps({"alice":alice,"bob":bob,"model":model}).encode()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            body=b"TEST-CANARY" if self.path=="/fixture" else reflected
            self.send_response(200 if self.path=="/fixture" else 403)
            self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    kept=[]
    monkeypatch.setattr(module,"remove_private_tree",lambda path:kept.append(Path(path)) or False)
    try:
        scope=manifest(f"http://127.0.0.1:{server.server_port}")
        monkeypatch.setenv("VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS",",".join(f"{k}={scope['target_url']}" for k in ("VIBEAUDIT_TEST_ALICE","VIBEAUDIT_TEST_BOB")))
        scope["auth_profiles"]=[{"id":"alice","credential_env":"VIBEAUDIT_TEST_ALICE"},{"id":"bob","credential_env":"VIBEAUDIT_TEST_BOB"}]
        scope["models"]=[{"id":"reviewer-a","credential_env":"VIBEAUDIT_TEST_MODEL"}]
        value=case();value.pop("hash");value["identity"]="alice";value["hash"]=canonical_hash(value)
        result=await runtime.run_case(scope,value,cancel_event=asyncio.Event(),request_hook=allow)
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)
    assert result["status"]=="pass",result
    [work_dir]=kept
    written=(work_dir/"supervisor-result.json").read_text(encoding="utf-8")
    assert "/private" in written
    assert not [secret for secret in (alice,bob,model) if secret in written]


@pytest.mark.parametrize("scanner,silencers",[
    ("semgrep",["--disable-nosem"]),
    ("gitleaks",["--gitleaks-ignore-path","/dev/null","--ignore-gitleaks-allow"]),
])
async def test_the_repository_under_test_cannot_silence_a_scanner(runtime,monkeypatch,tmp_path,scanner,silencers):
    # A "nosemgrep" or "gitleaks:allow" comment, or an ignore file, is the untrusted repository speaking: each scanner
    # runs with the harness's own config and none of the repository's suppressions.
    sent=[]
    async def capture(spec,**kwargs):
        sent.append(spec)
        return {"status":"blocked","reason":"captured","cleanup_confirmed":True}
    monkeypatch.setattr(runtime,"execute_tool",capture)
    await runtime.run_scanner(scanner,str(tmp_path),manifest=manifest(),cancel_event=asyncio.Event())
    [spec]=sent
    argv=spec["argv"]
    assert all(flag in argv for flag in silencers),argv
    assert "/inputs/" in argv[argv.index("--config")+1],argv


def recorded(path,status,body,identity=None):
    return {"case_id":"case-1","method":"GET","path":path,"identity":identity,"status_code":status,"body":body,"complete":True}


@pytest.mark.parametrize("claim,main,expected",[
    ("pass",recorded("/private",200,"TEST-CANARY"),"fail"),         # a leak the supervisor saw cannot be hidden
    ("fail",recorded("/private",403,"Forbidden"),"inconclusive"),   # nor can a finding be invented
    ("pass",recorded("/private",403,"Forbidden"),"pass"),
    ("pass",recorded("/private",403,"Forbidden",identity="tenant-b"),"inconclusive"),
])
def test_controller_verdict_comes_from_supervisor_records(claim,main,expected):
    from vibe_audit.worker_runtime import supervised_verdict
    result=supervised_verdict(case(),{"status":claim,"reason":"worker says so","observations":[{"kind":"http_response","provenance":"adapter.http","case_id":"case-1"}],
                                      "broker_observations":[recorded("/fixture",200,"TEST-CANARY"),main]})
    assert (result["status"],result["worker_status"])==(expected,claim)
    assert all(o["recorded_by"]=="supervisor" for o in result["observations"])


def test_controller_keeps_worker_failure_states():
    from vibe_audit.worker_runtime import supervised_verdict
    result={"status":"outcome_unknown","reason":"lost","broker_observations":[recorded("/private",200,"TEST-CANARY")]}
    kept=supervised_verdict(case(),result)
    assert (kept["status"],kept["reason"],kept["broker_observations"])==("outcome_unknown","lost",result["broker_observations"])


@pytest.mark.parametrize("claim",["blocked","execution_error","completed","outcome_unknown"])
def test_supervisor_recorded_leak_stands_whatever_the_worker_returns(claim):
    from vibe_audit.worker_runtime import supervised_verdict
    # Extra keys are the worker's claims: none may replace the supervisor's verdict.
    result=supervised_verdict(case(),{"status":claim,"security_status":"pass","fixture_observations":[{"kind":"precondition"}],
                                      "broker_observations":[recorded("/fixture",200,"TEST-CANARY"),recorded("/private",200,"TEST-CANARY")]})
    assert result["status"]=="fail" and result["worker_status"]==claim
    assert "security_status" not in result and "fixture_observations" not in result
    # A leak recorded before a dispatch was lost is still a finding, but the target needs a reset first.
    assert result.get("target_state_confirmed",True) is (claim!="outcome_unknown")


def test_sequence_rows_must_match_supervisor_records():
    from vibe_audit.worker_runtime import supervised_sequence
    spec={"requests":[{"id":"control"},{"id":"main"}]}
    records=[recorded("/fixture",200,"TEST-CANARY"),recorded("/private",403,"Forbidden")]
    honest={"status":"completed","observations":[{"id":"control","status_code":200,"body":"TEST-CANARY"},{"id":"main","status_code":403,"body":"Forbidden"}],"broker_observations":records}
    rows=lambda result:[(row["id"],row["status_code"],row["body"]) for row in result["observations"]]
    checked=supervised_sequence(spec,honest)
    assert checked["status"]=="completed" and rows(checked)==[("control",200,"TEST-CANARY"),("main",403,"Forbidden")]
    forged=copy.deepcopy(honest);forged["observations"][1]["body"]="Forbidden, honestly"
    assert supervised_sequence(spec,forged)["status"]=="execution_error"
    invented=copy.deepcopy(honest);invented["broker_observations"]=records[:1]
    assert supervised_sequence(spec,invented)["status"]=="execution_error"
    # Step labels and fixture observations come from the sealed order, never from the worker.
    relabelled=copy.deepcopy(honest);relabelled["observations"][0]["id"]="main";relabelled["observations"][1]["id"]="control:fixture"
    relabelled["fixture_observations"]=[{"kind":"precondition","name":"fixture","value":True}]
    checked=supervised_sequence(spec,relabelled)
    assert rows(checked)==[("control",200,"TEST-CANARY"),("main",403,"Forbidden")] and "fixture_observations" not in checked
    # The relay's 502 for a request the supervisor refused ends the sequence; it is not a forgery.
    refused={"status":"inconclusive","observations":[honest["observations"][0],{"id":"main","status_code":502,"body":"Broker denied request"}],"broker_observations":records[:1]}
    checked=supervised_sequence(spec,refused)
    assert checked["status"]=="inconclusive" and rows(checked)==[("control",200,"TEST-CANARY")]


def test_controller_redacts_decoded_artifacts_and_escaped_credentials(monkeypatch):
    from vibe_audit.worker_runtime import redact_credentials
    monkeypatch.setenv("VIBEAUDIT_TEST_KEY",'key-"q"-0123456789')
    scope={"auth_profiles":[],"models":[{"id":"m","credential_env":"VIBEAUDIT_TEST_KEY"}]}
    result=redact_credentials({"artifacts":{"zap.json":json.dumps({"evidence":'key-"q"-0123456789'}).encode()},
                               "observations":[{"body":'raw key-"q"-0123456789'}]},scope)
    assert result["artifacts"]["zap.json"]==b'{"evidence": "[REDACTED_CREDENTIAL]"}'
    assert result["observations"][0]["body"]=="raw [REDACTED_CREDENTIAL]"


def test_supervisor_never_receives_a_model_key_as_a_target_credential(monkeypatch):
    from vibe_audit.worker_runtime import _client_env
    monkeypatch.setenv("VIBEAUDIT_ALICE_TOKEN","alice-token")
    monkeypatch.setenv("VIBEAUDIT_BOB_TOKEN","shared-model-key")
    monkeypatch.setenv("VIBEAUDIT_MODEL_KEY","shared-model-key")
    monkeypatch.setenv("VIBEAUDIT_CAROL_TOKEN","carol-token")
    monkeypatch.setenv("VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS","VIBEAUDIT_ALICE_TOKEN=http://127.0.0.1:9000,VIBEAUDIT_BOB_TOKEN=http://127.0.0.1:9000,"
                       "VIBEAUDIT_CAROL_TOKEN=http://127.0.0.1:9001")
    scope={"target_url":"http://127.0.0.1:9000",
           "auth_profiles":[{"id":p,"credential_env":f"VIBEAUDIT_{p.upper()}_TOKEN"} for p in ("alice","bob","carol")],
           "models":[{"id":"m","credential_env":"VIBEAUDIT_MODEL_KEY"}]}
    env=_client_env(scope)
    assert env["VIBEAUDIT_ALICE_TOKEN"]=="alice-token"
    assert "VIBEAUDIT_BOB_TOKEN" not in env and "VIBEAUDIT_MODEL_KEY" not in env
    # A credential bound to another origin never enters the supervisor's environment; the binding itself does,
    # so the supervisor's own last check reads the operator's environment, not the run.
    assert "VIBEAUDIT_CAROL_TOKEN" not in env and env["VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS"].startswith("VIBEAUDIT_ALICE_TOKEN=")
    monkeypatch.setenv("VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS","not a binding")
    assert not {"VIBEAUDIT_ALICE_TOKEN","VIBEAUDIT_CAROL_TOKEN"}&set(_client_env(scope))


def test_supervisor_that_cannot_start_reports_nothing_to_clean_up(tmp_path):
    from vibe_audit.worker_entry import read_frame
    entry=Path(__file__).resolve().parents[1]/"backend"/"vibe_audit"/"worker_entry.py"
    # The capability names a different specification, so the supervisor refuses before any worker exists.
    task={"capability":{"id":"lease","token":"t","binding":{"spec_hash":"another-spec"}},"worker_id":"w","spec":{"tool_id":"http_case"},
          "database_path":str(tmp_path/"leases.sqlite3"),"manifest":{}}
    done=subprocess.run([sys.executable,"-I",str(entry),"supervise"],input=(json.dumps(task)+"\n").encode(),capture_output=True,timeout=30)
    assert done.returncode==2
    import io
    result=read_frame(io.BytesIO(done.stdout))["result"]
    assert (result["status"],result["cleanup_confirmed"],result["not_started"])==("blocked",True,True)


async def test_supervisor_pipe_failure_cleans_up_instead_of_leaking(runtime,monkeypatch):
    """A supervisor that dies before reading its task must not leave the lease,
    the active table or the outcome unsettled: control or observation failure cannot count as clean."""
    class ClosedPipe:
        def write(self,data):raise BrokenPipeError("supervisor died before reading its task")
        async def drain(self):pass
        def is_closing(self):return False
        def close(self):pass
    class DeadSupervisor:
        class Stream:
            def __init__(self):self.data=b""
            async def readline(self):return self.data
            async def read(self,size=-1):return self.data
        def __init__(self):
            self.pid=424242;self.returncode=None;self.stdin=ClosedPipe()
            self.stdout=self.Stream();self.stderr=self.Stream()
        async def wait(self):self.returncode=1;return 1
    spawned=[]
    async def broken_exec(*args,**kwargs):
        spawned.append(args);return DeadSupervisor()
    monkeypatch.setattr(asyncio,"create_subprocess_exec",broken_exec)
    result=await runtime.execute_tool({"operation":"http_case","tool_id":"http_case","cases":[case()],"phase":"blackbox","timeout_seconds":5},
                                      manifest=manifest(),cancel_event=asyncio.Event(),request_hook=allow)
    assert spawned
    assert (result["status"],result["cleanup_confirmed"])==("outcome_unknown",False)
    assert runtime.active=={}
    states=[row[0] for row in runtime.leases._sql("SELECT state FROM worker_tasks").fetchall()]
    assert states and set(states)<={"outcome_unknown"}


async def test_cancel_before_dispatch_revokes_the_lease_and_removes_the_work_tree(runtime,monkeypatch):
    """A task.cancel() landing after the lease is issued but before the supervisor is
    supervised must still revoke the lease and remove the unredacted work tree, and
    report a blocked cancel rather than escaping as a bare CancelledError."""
    noted=[]
    monkeypatch.setattr("vibe_audit.worker_runtime.note_failure",lambda *a,**k:noted.append(a))
    async def cancelled_launch(*a,**k):raise asyncio.CancelledError
    monkeypatch.setattr(runtime,"_launch_supervisor",cancelled_launch)
    result=await runtime.execute_tool({"operation":"http_case","tool_id":"http_case","cases":[case()],"phase":"blackbox","timeout_seconds":5},
                                      manifest=manifest(),cancel_event=asyncio.Event(),request_hook=allow)
    assert (result["status"],result["cleanup_confirmed"],result["reason"])==("blocked",True,"Cancelled before any dispatch")
    assert runtime.active=={}
    assert list(Path(runtime.root).glob("w-*"))==[]
    states=[row[0] for row in runtime.leases._sql("SELECT state FROM worker_tasks").fetchall()]
    assert states and set(states)<={"outcome_unknown"}
    assert noted==[]  # a deliberate cancel is not a worker-prerequisite failure


async def test_cancel_after_the_worker_started_stays_outcome_unknown(runtime,monkeypatch):
    """A cancel after the supervisor process exists cannot be reported clean: its
    teardown is unconfirmed, so the lease is revoked and the outcome stays unknown."""
    class FakeProc:
        def __init__(self):self.pid=0;self.stdin=None
    async def fake_launch(spec,manifest,image,cap,private):return FakeProc(),{},(lambda v:None)
    async def fake_supervise(*a,**k):return None
    async def cancelled_finish(*a,**k):raise asyncio.CancelledError
    monkeypatch.setattr(runtime,"_launch_supervisor",fake_launch)
    monkeypatch.setattr(runtime,"_supervise",fake_supervise)
    monkeypatch.setattr(runtime,"_finish_tool_run",cancelled_finish)
    result=await runtime.execute_tool({"operation":"http_case","tool_id":"http_case","cases":[case()],"phase":"blackbox","timeout_seconds":5},
                                      manifest=manifest(),cancel_event=asyncio.Event(),request_hook=allow)
    assert (result["status"],result["cleanup_confirmed"])==("outcome_unknown",False)
    assert result["reason"]=="Cancelled after the worker started; do not replay"
    states=[row[0] for row in runtime.leases._sql("SELECT state FROM worker_tasks").fetchall()]
    assert states and set(states)<={"outcome_unknown"}


async def test_tool_inventory_resolves_pins_like_execution(tmp_path):
    """The inventory must describe the pin execution would actually use."""
    shared="example/worker@sha256:"+"a"*64
    rt=WorkerRuntime(tmp_path,backend="docker",image_pins={"worker":shared},allow_process_test=True)
    try:
        rows=await rt.tool_inventory()
        by_id={row["id"]:row for row in rows}
        assert all(row["image_pin"]==shared for row in rows)
        assert by_id["semgrep"]["image_pin"]==by_id["zap"]["image_pin"]==shared
    finally:
        rt.leases.close()


async def test_pre_send_revocation_is_known_not_unknown(runtime,monkeypatch):
    """Nothing that never reached the target may demand reconciliation: an egress
    revocation or lease expiry before the request is sent stays a known outcome."""
    import sys
    import vibe_audit.adapters as adapters_module
    from vibe_audit import lease as lease_module, target_transport as transport_module
    from vibe_audit.worker_entry import NotSent,Supervisor
    monkeypatch.setitem(sys.modules,"adapters",adapters_module)
    # The worker runs these modules flat in production; map them so the same class objects are compared here.
    monkeypatch.setitem(sys.modules,"lease",lease_module)
    monkeypatch.setitem(sys.modules,"target_transport",transport_module)
    sup=Supervisor.__new__(Supervisor)
    sup.manifest=manifest()
    sup.lease=runtime.leases
    sup.worker_id="w"
    sup.socket_lock=threading.Lock()
    sup.sockets=set()
    sup.revoked=threading.Event()
    sup.cap=runtime.leases.issue(run_id="pre-send",case_hash="case",threat_hash="threat",manifest_hash="m",
                                 max_requests=5,ttl_seconds=5,max_seconds=30,operation="http_case",repetition=0,spec_hash="s")
    runtime.leases.claim(sup.cap,"w")
    sup.revoked.set()
    # Each refusal names its own reason: a refused connection to the unused port is a NotSent too.
    with pytest.raises(NotSent,match="Egress revoked"):
        sup.forward("GET","/private",{},None)
    assert not getattr(sup,"unknown_dispatch",False)
    # An expired lease also stops the request before it is sent. It is claimed while still valid however slowly the
    # runner gets there (a 0.1s lease once expired between issue and claim on Windows CI), then its clock runs past it.
    expired=runtime.leases.issue(run_id="pre-send-2",case_hash="case",threat_hash="threat",manifest_hash="m",
                                 max_requests=5,ttl_seconds=5,max_seconds=30,operation="http_case",repetition=1,spec_hash="s")
    runtime.leases.claim(expired,"w")
    sup.cap=expired;sup.revoked=threading.Event()
    real=runtime.leases.clock
    runtime.leases.clock=lambda:real()+6
    with pytest.raises(NotSent,match="lease is no longer valid"):
        sup.forward("GET","/private",{},None)


def test_controller_redacts_credentials_reflected_in_escaped_forms(monkeypatch):
    from vibe_audit.worker_runtime import redact_credentials
    monkeypatch.setenv("VIBEAUDIT_TEST_KEY","bob/secret token")
    scope={"auth_profiles":[{"id":"bob","credential_env":"VIBEAUDIT_TEST_KEY"}],"models":[]}
    for reflected in ['bob\\/secret token','bob%2Fsecret%20token','bob/secret token']:
        assert "[REDACTED_CREDENTIAL]" in redact_credentials({"body":"echo "+reflected},scope)["body"]


def test_broker_reads_no_oversized_frame_before_its_token_check():
    import io
    from vibe_audit.worker_entry import read_frame,BROKER_FRAME
    with pytest.raises(ValueError,match="oversized"):
        read_frame(io.BytesIO(b"{" + b" "*(BROKER_FRAME+10) + b"}\n"),BROKER_FRAME)
    assert read_frame(io.BytesIO(b'{"ok":true}\n'),BROKER_FRAME)=={"ok":True}


@pytest.mark.skipif(os.name!="posix",reason="Hard-crash integration uses POSIX process semantics")
def test_controller_hard_crash_leaves_independent_guardian_to_revoke_and_kill(tmp_path):
    import vibe_audit.worker_runtime as module
    backend=str(Path(module.__file__).parents[1]);root=tmp_path/"runtime";marker=tmp_path/"ready.json"
    script=tmp_path/"controller.py"
    script.write_text("import sys,asyncio,json\nfrom pathlib import Path\nsys.path.insert(0,"+repr(backend)+")\nfrom vibe_audit.worker_runtime import WorkerRuntime\n"
        +"async def go():\n rt=WorkerRuntime("+repr(str(root))+",backend='process_test',allow_process_test=True,ttl_seconds=5)\n"
        +" async def allow(**kw):pass\n"
        +" op=asyncio.create_task(rt.execute_tool({'operation':'selftest','selftest':'spawn_child','timeout_seconds':60},manifest="+repr(manifest())+",cancel_event=asyncio.Event(),request_hook=allow))\n"
        +" for i in range(500):\n  values=list(rt.active.values())\n  if values and (Path(values[0]['work_dir'])/'out/child_pid.txt').exists():\n   Path("+repr(str(marker))+ ").write_text(json.dumps(values[0]))\n   break\n  await asyncio.sleep(.05)\n await op\nasyncio.run(go())\n")
    controller=subprocess.Popen([sys.executable,"-I",str(script)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        deadline=time.monotonic()+30
        while not marker.exists() and time.monotonic()<deadline:time.sleep(.05)
        assert marker.exists()
        active=json.loads(marker.read_text());controller.kill();controller.wait(timeout=5)
        result_file=Path(active["work_dir"])/"supervisor-result.json"
        deadline=time.monotonic()+20
        while not result_file.exists() and time.monotonic()<deadline:time.sleep(.05)
        result=json.loads(result_file.read_text())
        assert result["status"]=="outcome_unknown" and result["cleanup_confirmed"]
        assert result["lifecycle"].index("network_revoked")<result["lifecycle"].index("worker_termination_started")
        store=LeaseStore(root/"worker-leases.sqlite3")
        try:assert store.task(active["capability"]["task_id"])["state"]=="outcome_unknown"
        finally:store.close()
    finally:
        if controller.poll() is None:controller.kill();controller.wait(timeout=5)


async def test_cancel_closes_network_before_killing_process_tree(runtime):
    cancel=asyncio.Event()
    operation=asyncio.create_task(runtime.execute_tool({"operation":"selftest","selftest":"spawn_child","timeout_seconds":30},manifest=manifest(),cancel_event=cancel,request_hook=allow))
    for _ in range(500):
        active=list(runtime.active.values())
        # The worker creates the file before it writes the PID, so wait for the content, not the name.
        pid_file=Path(active[0]["work_dir"])/"out/child_pid.txt" if active else None
        if pid_file and pid_file.exists() and pid_file.read_text().strip():break
        await asyncio.sleep(.05)
    assert active
    child_pid=int(pid_file.read_text())
    cancel.set();result=await asyncio.wait_for(operation,30)
    assert result["status"]=="outcome_unknown"
    assert result["lifecycle"].index("network_revoked")<result["lifecycle"].index("worker_termination_started")
    if os.name=="posix":
        try:
            os.kill(child_pid,0)
            status=Path(f"/proc/{child_pid}/stat").read_text().split()[2]
            assert status=="Z"  # reparented, already dead, pending init reaping
        except ProcessLookupError:pass


def test_guardian_tolerates_transient_lease_errors(runtime,monkeypatch):
    """One lease-database hiccup must not kill a mid-flight worker; three
    consecutive failures still fail closed."""
    import sys
    import time as time_module
    from vibe_audit import lease as lease_module
    from vibe_audit.worker_entry import Supervisor
    monkeypatch.setitem(sys.modules,"lease",lease_module)
    class FlakyLease:
        def __init__(self):self.calls=0
        def validate(self,cap,worker_id):
            self.calls+=1
            raise RuntimeError("database is locked")
        def revoke(self,*args,**kwargs):pass
    sup=Supervisor.__new__(Supervisor)
    sup.cap=runtime.leases.issue(run_id="guardian",case_hash="c",threat_hash="t",manifest_hash="m",
                                 max_requests=5,ttl_seconds=5,max_seconds=30,operation="http_case",repetition=0,spec_hash="s")
    sup.worker_id="w"
    sup.lease=FlakyLease()
    sup.revoked=threading.Event()
    sup.controller_alive=True
    sup.last_heartbeat=time_module.monotonic()
    sup.sockets=set();sup.socket_lock=threading.Lock()
    sup.grants={};sup.grant_lock=threading.Lock()
    revoked=[]
    monkeypatch.setattr(sup,"revoke_network",lambda reason="":(revoked.append(reason),sup.revoked.set()))
    thread=threading.Thread(target=sup.guardian,daemon=True);thread.start()
    deadline=time_module.monotonic()+0.4
    while sup.lease.calls<2 and time_module.monotonic()<deadline:time_module.sleep(0.02)
    assert not revoked and sup.lease.calls>=1
    thread.join(timeout=3)
    assert revoked==["Durable lease authority unavailable"]


async def test_heartbeat_renews_off_the_event_loop(tmp_path,monkeypatch):
    """A slow lease database must not stall the controller event loop: renewal
    runs in a worker thread while grants and results keep flowing."""
    # A generous TTL keeps the supervisor's guardian from failing closed on
    # platform scheduling jitter alone: three missed heartbeats must stay far
    # above normal process-spawn and thread-wakeup latency.
    rt=WorkerRuntime(tmp_path,backend="process_test",allow_process_test=True,ttl_seconds=2.0)
    try:
        loop_thread=threading.get_ident()
        real=rt.leases.renew
        idents=[]
        def wrapped(capability,*args,**kwargs):
            idents.append(threading.get_ident())
            return real(capability,*args,**kwargs)
        monkeypatch.setattr(rt.leases,"renew",wrapped)
        cancel=asyncio.Event()
        operation=asyncio.create_task(rt.execute_tool({"operation":"selftest","selftest":"spawn_child","timeout_seconds":30},manifest=manifest(),cancel_event=cancel,request_hook=allow))
        def claimed():
            with rt.leases.lock:
                return any(row[0]=="active" for row in rt.leases._sql("SELECT state FROM worker_leases").fetchall())
        # Heartbeats renew four times per TTL whether or not the supervisor has started. A cancel before its claim
        # ends the task as blocked (no worker started), so count three renewals only once the supervisor holds the
        # lease; a slow interpreter start (Windows) can take longer than three renewals.
        renewed_at_claim=None
        for _ in range(600):
            if renewed_at_claim is None and claimed(): renewed_at_claim=len(idents)
            if renewed_at_claim is not None and len(idents)>=renewed_at_claim+3: break
            await asyncio.sleep(.05)
        cancel.set()
        result=await asyncio.wait_for(operation,30)
        assert renewed_at_claim is not None,"the supervisor never claimed its lease"
        assert result["status"]=="outcome_unknown",result
        assert len(idents)>=renewed_at_claim+3,idents
        assert loop_thread not in set(idents)
    finally:
        rt.leases.close()


def test_docker_control_confirms_absent_container_and_reports_real_failures(monkeypatch):
    """The production teardown path: a daemon-reported missing container counts as
    confirmed cleanup, while daemon failures stay unconfirmed."""
    import vibe_audit.worker_entry as worker_entry_module
    from vibe_audit.worker_entry import Supervisor
    sup=Supervisor.__new__(Supervisor)
    sup.task={"container_name":"vibeaudit-worker-"+"a"*32}
    def absent(method,path,timeout=5):return (404,b"no such container")
    monkeypatch.setattr(worker_entry_module,"docker_api",absent)
    assert sup.docker_control("kill",sup.task["container_name"]) is True
    assert sup.docker_control("wait",sup.task["container_name"]) is True
    assert sup.docker_control("rm","--force",sup.task["container_name"]) is True
    def failing(method,path,timeout=5):return (500,b"daemon unavailable")
    monkeypatch.setattr(worker_entry_module,"docker_api",failing)
    assert sup.docker_control("wait",sup.task["container_name"]) is False
    def raising(method,path,timeout=5):raise OSError("socket gone")
    monkeypatch.setattr(worker_entry_module,"docker_api",raising)
    assert sup.docker_control("kill",sup.task["container_name"]) is False
    assert sup.docker_control("invent",sup.task["container_name"]) is False


@pytest.mark.parametrize("options,available",[
    (["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"],True),
    (["name=seccomp,profile=default","name=userns"],True),
    (["name=apparmor","name=seccomp,profile=unconfined"],False),
    (["name=apparmor"],False),
    (None,False),
])
@pytest.mark.skipif(os.name!="posix",reason="The Docker runtime is Linux-only; elsewhere it refuses before asking the daemon")
async def test_docker_runtime_requires_a_seccomp_profile(tmp_path,monkeypatch,options,available):
    import vibe_audit.worker_entry as worker_entry_module
    class Leases:
        postgres=True
    def info(method,path,timeout=5):
        return 200,{"OSType":"linux",**({"SecurityOptions":options} if options is not None else {})}
    monkeypatch.setattr(worker_entry_module,"docker_api",info)
    rt=WorkerRuntime(tmp_path,lease_store=Leases(),docker_binary="/usr/bin/docker")
    result=await rt.capabilities()
    assert result["available"] is available
    if available:
        assert result["production_ready"] is True and "seccomp" in result["security_options"]
    else:
        assert "seccomp" in result["reason"] and "production_ready" not in result


def test_docker_namespace_identity_mounts_are_fixed(tmp_path):
    dirs=[]
    for name in ("inputs","out","broker"):
        path=tmp_path/name;path.mkdir();dirs.append(path)
    kwargs=dict(prefix=["docker","--host","unix:///var/run/docker.sock"],image="sha256:"+"a"*64,name="vibeaudit-worker-"+"b"*32,inputs=dirs[0],broker=dirs[2])
    black=docker_command(**kwargs,phase="blackbox")
    white=docker_command(**kwargs,phase="whitebox")
    assert black[black.index("--network")+1]=="none"
    assert black[black.index("--user")+1]=="65533:65533"
    assert white[white.index("--user")+1]=="65532:65532"
    assert not any("target=/src" in arg for arg in black)
    assert not any("docker.sock,target" in arg for arg in black)
    # Tool output lives in a bounded in-container tmpfs, never a world-writable host directory.
    assert not any("target=/out" in arg for arg in black)
    assert black[black.index("/out:rw,nosuid,nodev,noexec,size=64m,mode=1777")-1]=="--tmpfs"
    # A white-box scanner parsing a hostile repository has no broker socket to reach the supervisor through.
    assert any("target=/broker" in arg for arg in black) and not any("target=/broker" in arg for arg in white)
    with pytest.raises(WorkerBlocked):docker_command(**kwargs,phase="blackbox",source_dir=tmp_path)


@pytest.mark.skipif(not (os.getenv("VIBEAUDIT_TEST_DATABASE_URL") and os.getenv("VIBEAUDIT_TEST_WORKER_IMAGE")),reason="Real Linux Docker image/PostgreSQL not provisioned")
async def test_real_docker_nonroot_network_none_without_source(tmp_path):
    store=LeaseStore(database_url=os.environ["VIBEAUDIT_TEST_DATABASE_URL"])
    rt=WorkerRuntime(tmp_path,lease_store=store,image_pins={"worker":os.environ["VIBEAUDIT_TEST_WORKER_IMAGE"]},ttl_seconds=20)
    try:
        result=await rt.execute_tool({"operation":"selftest","timeout_seconds":30},manifest=manifest(),cancel_event=asyncio.Event(),request_hook=allow)
        assert result["status"]=="completed",result
        assert result["isolation"]=="docker_network_none"
        inspected=json.loads(result["stdout"])
        assert inspected["uid"]==65533 and inspected["source_visible"] is False
        assert inspected["interfaces"]==["lo"]
        assert result["cleanup_confirmed"]
    finally:store.close()


async def test_white_box_task_gets_no_broker_target_scope_or_credentials(runtime,monkeypatch):
    from vibe_audit.worker_runtime import _client_env,phase_scope,supervisor_manifest
    monkeypatch.setenv("VIBEAUDIT_ALICE_TOKEN","alice-token")
    scope=manifest()
    scope["auth_profiles"]=[{"id":"alice","credential_env":"VIBEAUDIT_ALICE_TOKEN"}]
    scope["target_ca_pem"]="-----BEGIN CERTIFICATE-----\nMIIBprivateca\n-----END CERTIFICATE-----\n"
    monkeypatch.setenv("VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS","VIBEAUDIT_ALICE_TOKEN="+scope["target_url"])
    white=phase_scope(scope,"whitebox")
    assert not {"target_url","allowed_target_ips","allowed_requests","auth_profiles","target_ca_pem"}&set(supervisor_manifest(white))
    assert supervisor_manifest(phase_scope(scope,"blackbox"))["target_ca_pem"]==scope["target_ca_pem"]
    assert "VIBEAUDIT_ALICE_TOKEN" not in _client_env(white) and _client_env(phase_scope(scope,"blackbox"))["VIBEAUDIT_ALICE_TOKEN"]=="alice-token"
    # The binding names target origins; a supervisor without identities does not get it.
    assert "VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS" not in _client_env(white)
    assert "VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS" in _client_env(phase_scope(scope,"blackbox"))
    offered={}
    for phase in ("whitebox","blackbox"):
        # A fresh run for each phase: the same run and operation would reuse the first task's journaled result.
        result=await runtime.execute_tool({"operation":"selftest","phase":phase,"timeout_seconds":30},manifest={**scope,"run_id":uuid.uuid4().hex},
                                          cancel_event=asyncio.Event(),request_hook=allow)
        assert result["status"]=="completed",result
        offered[phase]=json.loads(result["stdout"])["broker_offered"]
    assert offered=={"whitebox":False,"blackbox":True}


async def test_white_box_supervisor_is_started_without_target_credentials(runtime,monkeypatch):
    monkeypatch.setenv("VIBEAUDIT_ALICE_TOKEN","alice-token")
    scope=manifest()
    scope["auth_profiles"]=[{"id":"alice","credential_env":"VIBEAUDIT_ALICE_TOKEN"}]
    monkeypatch.setenv("VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS","VIBEAUDIT_ALICE_TOKEN="+scope["target_url"])
    started={}
    async def refuse(*args,env=None,**kwargs):
        started[len(started)]=env
        raise OSError("synthetic: supervisor not started")
    monkeypatch.setattr(asyncio,"create_subprocess_exec",refuse)
    for phase in ("whitebox","blackbox"):
        await runtime.execute_tool({"operation":"selftest","phase":phase,"timeout_seconds":30},manifest={**scope,"run_id":uuid.uuid4().hex},
                                   cancel_event=asyncio.Event(),request_hook=allow)
    assert "VIBEAUDIT_ALICE_TOKEN" not in started[0] and started[1]["VIBEAUDIT_ALICE_TOKEN"]=="alice-token"


async def test_real_worker_sees_only_its_view_of_a_model_case(runtime,target):
    origin,seen=target
    value=case();value.pop("hash")
    value.update(title="model-written title text",designed_by="model")
    value["preconditions"][0]["name"]="model-written control name"
    value["hash"]=canonical_hash(value)
    result=await runtime.run_case(manifest(origin),value,cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="pass",result
    # The worker reports what it was given: a numbered control, and nothing the model wrote only to pass on.
    assert [o.get("name") for o in result["worker_observations"] if o.get("kind")=="precondition"]==["control-1"]
    assert "model-written" not in json.dumps(result["worker_observations"])
    # The supervisor's own records keep the sealed case's names.
    assert [o["name"] for o in result["observations"] if o["kind"]=="precondition"]==["model-written control name"]


@pytest.fixture
def header_target():
    seen=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            seen.append((self.path,self.headers.get("Accept"),self.headers.get("If-None-Match")))
            body=b"TEST-CANARY" if self.path=="/fixture" else b"Forbidden"
            self.send_response(200 if self.path=="/fixture" else 403)
            self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    yield f"http://127.0.0.1:{server.server_port}",seen
    server.shutdown();server.server_close();thread.join(timeout=2)


async def test_real_worker_sends_the_header_values_the_operator_listed(runtime,header_target):
    # The worker's own manifest has no allowed_requests: the per-endpoint list is the supervisor's check.
    origin,seen=header_target
    scope=manifest(origin)
    scope["allowed_requests"]=[{"method":"GET","path":"/fixture","model_headers":{"If-None-Match":["*"]}},
                               {"method":"GET","path":"/private","model_headers":{"Accept":["text/html"]}}]
    value=case();value.pop("hash")
    value.update(designed_by="model",headers={"Accept":"text/html"})
    value["preconditions"][0]["headers"]={"If-None-Match":"*"}
    value["hash"]=canonical_hash(value)
    result=await runtime.run_case(scope,value,cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="pass",result
    assert [(p,i) for p,_,i in seen if p=="/fixture"]==[("/fixture","*")] and ("/private","text/html",None) in seen,seen
    # A vocabulary value the operator did not list for that endpoint passes the worker (it has no list) and stops at the
    # supervisor: the control on /fixture is still sent through the broker, the case on /private never is.
    seen.clear()
    scope["allowed_requests"][1]["model_headers"]={"Accept":["application/xml"]}
    scope["run_id"]=uuid.uuid4().hex
    result=await runtime.run_case(scope,value,cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="inconclusive" and [p for p,_,_ in seen]==["/fixture"],(result,seen)
    assert [o["path"] for o in result["broker_observations"]]==["/fixture"],result["broker_observations"]
    # The control passed (supervisor record), so the worker did send /private and the relay refused it (502): the stop
    # is the supervisor's list check, not an unmet control.
    assert [o["value"] for o in result["observations"] if o["kind"]=="precondition"]==[True],result["observations"]
    assert 502 in [o.get("status_code") for o in result["worker_observations"] if o.get("kind")!="precondition"],result["worker_observations"]
    # A value outside the fixed vocabulary is refused by the worker itself, before any request is sent.
    seen.clear()
    outside=dict(value,headers={"Accept":"application/x-sk-live-0123456789"});outside.pop("hash")
    outside["hash"]=canonical_hash(outside)
    scope["run_id"]=uuid.uuid4().hex
    result=await runtime.run_case(scope,outside,cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="blocked" and seen==[] and result["broker_observations"]==[],(result,seen)
    # The worker ran and refused the header itself, rather than the task never starting.
    assert "worker_started" in result["lifecycle"] and "request header" in result["worker_reason"],result


@pytest.mark.skipif(os.name!="posix",reason="The Docker runtime is Linux-only; elsewhere it refuses before measuring the socket path")
async def test_docker_runtime_rejects_a_work_root_too_long_for_the_broker_socket(tmp_path,monkeypatch):
    import vibe_audit.worker_entry as worker_entry_module
    class Leases:
        postgres=True
    def info(method,path,timeout=5):
        return 200,{"OSType":"linux","SecurityOptions":["name=seccomp,profile=builtin"]}
    monkeypatch.setattr(worker_entry_module,"docker_api",info)
    tmp_path=tmp_path.resolve()
    base=len(os.fsencode(tmp_path))+1
    deep=tmp_path/("d"*max(1,78-base))
    assert len(os.fsencode(deep))>=78
    result=await WorkerRuntime(deep,lease_store=Leases(),docker_binary="/usr/bin/docker").capabilities()
    assert result["available"] is False and "work_root" in result["reason"]
    if base<77:
        fits=tmp_path/("d"*(77-base))
        assert len(os.fsencode(fits))==77
        assert (await WorkerRuntime(fits,lease_store=Leases(),docker_binary="/usr/bin/docker").capabilities())["available"] is True


async def test_lease_outage_that_also_fails_the_revoke_is_unknown_not_blocked(tmp_path,monkeypatch):
    """Requests may already be out when the lease database goes away; the controller
    cannot then report 'nothing dispatched, cleanup confirmed'."""
    # A one-second TTL leaves a slow process start (Windows runners) time to claim before the outage begins.
    rt=WorkerRuntime(tmp_path,backend="process_test",allow_process_test=True,ttl_seconds=1.0)
    try:
        real=rt.leases.renew
        def fail_once_claimed(capability,*args,**kwargs):
            with rt.leases.lock:
                row=rt.leases._sql("SELECT state FROM worker_leases WHERE id=?",(capability["id"],)).fetchone()
            if row and row[0]=="active": raise RuntimeError("lease database unavailable")
            return real(capability,*args,**kwargs)
        def revoke_down(*args,**kwargs): raise RuntimeError("lease database unavailable")
        monkeypatch.setattr(rt.leases,"renew",fail_once_claimed)
        monkeypatch.setattr(rt.leases,"revoke",revoke_down)
        result=await rt.execute_tool({"operation":"selftest","selftest":"spawn_child","timeout_seconds":30},
                                     manifest=manifest(),cancel_event=asyncio.Event(),request_hook=allow)
        # The supervisor still tore its worker down, so its own unknown outcome is what reaches the run.
        assert result["status"]=="outcome_unknown" and "before any dispatch" not in result["reason"],result
        assert rt.active=={}
    finally:
        rt.leases.close()


async def test_controller_failure_after_the_supervisor_started_is_unknown(runtime,monkeypatch):
    import vibe_audit.worker_runtime as module
    def broken(*args,**kwargs): raise OSError("disk went away")
    monkeypatch.setattr(module,"remove_private_tree",broken)
    result=await runtime.execute_tool({"operation":"selftest","timeout_seconds":30},
                                      manifest=manifest(),cancel_event=asyncio.Event(),request_hook=allow)
    assert (result["status"],result["cleanup_confirmed"])==("outcome_unknown",False),result
    assert "before any dispatch" not in result["reason"]


@pytest.mark.parametrize("artifacts",[{"x":1},{"x":"not base64!"},["x"],"x"])
def test_malformed_worker_artifacts_keep_the_supervisor_recorded_leak(artifacts):
    from vibe_audit.worker_runtime import finish_result,supervised_verdict
    claimed={"status":"pass","artifacts":artifacts,"cleanup_confirmed":True,
             "broker_observations":[recorded("/fixture",200,"TEST-CANARY"),recorded("/private",200,"TEST-CANARY")]}
    finished=finish_result({"operation":"http_case"},claimed)
    assert finished["status"]=="execution_error" and "artifacts" not in finished
    assert supervised_verdict(case(),finished)["status"]=="fail"


async def test_supervisor_drops_fields_only_it_may_set(runtime):
    result=await runtime.execute_tool({"operation":"selftest","selftest":"forge","timeout_seconds":30},
                                      manifest=manifest(),cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"]=="completed" and result["cleanup_confirmed"] is True,result
    assert result["deployment_changed"] is False and result["broker_observations"]==[]
    assert result["isolation"]=="process_unisolated_test_only" and result["simulated"] is True
    assert "resumed_from_journal" not in result and result["work_dir_removed"] is True


@pytest.mark.parametrize("profile",[{"backend":"process_test","allow_process_test":True},{"backend":"process_test"},{"allow_process_test":True}])
def test_a_runtime_profile_cannot_select_the_unisolated_process_backend(tmp_path,profile):
    from vibe_audit.worker_runtime import load_config
    path=tmp_path/"runtime.json"
    path.write_text(json.dumps({"profiles":{"default":{"work_root":str(tmp_path/"w"),**profile}}}))
    with pytest.raises(WorkerBlocked):
        load_config(config_path=str(path))


def test_a_trickling_target_cannot_hold_a_request_past_its_deadline(runtime,monkeypatch):
    """Each read gets a fresh 5s socket timeout, so only an overall deadline stops a target sending a byte every few seconds."""
    import vibe_audit.adapters as adapters_module
    from vibe_audit import lease as lease_module, target_transport as transport_module
    from vibe_audit.worker_entry import Supervisor
    monkeypatch.setitem(sys.modules,"adapters",adapters_module)
    monkeypatch.setitem(sys.modules,"lease",lease_module)
    monkeypatch.setitem(sys.modules,"target_transport",transport_module)
    stop=threading.Event()
    class Slow(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            self.send_response(200);self.send_header("Content-Length","100");self.end_headers()
            while not stop.is_set():
                try: self.wfile.write(b"x");self.wfile.flush()
                except OSError: return
                stop.wait(.2)
    server=ThreadingHTTPServer(("127.0.0.1",0),Slow)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        sup=Supervisor.__new__(Supervisor)
        sup.manifest=manifest(f"http://127.0.0.1:{server.server_port}")
        sup.lease=runtime.leases;sup.worker_id="w"
        sup.socket_lock=threading.Lock();sup.sockets=set();sup.revoked=threading.Event()
        sup.cap=runtime.leases.issue(run_id="trickle",case_hash="case",threat_hash="threat",manifest_hash="m",
                                     max_requests=5,ttl_seconds=5,max_seconds=30,operation="http_case",repetition=0,spec_hash="s")
        runtime.leases.claim(sup.cap,"w")
        started=time.monotonic()
        import http.client
        from vibe_audit.worker_entry import Unusable
        with pytest.raises((Unusable,OSError,http.client.HTTPException)):
            sup.forward("GET","/private",{},None,time.monotonic()+1)
        assert time.monotonic()-started<4
    finally:
        stop.set();server.shutdown();server.server_close()


async def test_the_supervisor_enforces_the_worker_time_limit_inside_a_longer_lease(runtime):
    started=time.monotonic()
    result=await runtime.execute_tool({"operation":"selftest","selftest":"sleep","sleep_seconds":120,"timeout_seconds":5},
                                      manifest=manifest(),cancel_event=asyncio.Event(),request_hook=allow)
    assert result["status"] in {"blocked","outcome_unknown"} and result["status"]!="completed",result
    assert time.monotonic()-started<20
    # The lease is sized for creation and teardown around the worker's own limit.
    from vibe_audit.worker_runtime import task_budget
    assert task_budget(5)==15+5+5+40


@pytest.mark.parametrize("server,expected",[("1.47","/v1.47/info"),("1.53","/v1.52/info"),("1.43",None),("",None)])
def test_docker_api_version_is_negotiated_with_the_daemon(monkeypatch,server,expected):
    import vibe_audit.worker_entry as module
    calls=[]
    def fake(method,path,timeout):
        calls.append(path)
        return (200,{"ApiVersion":server}) if path=="/version" else (200,{})
    monkeypatch.setattr(module,"_docker_request",fake)
    monkeypatch.setattr(module,"_docker_api_version",None)
    if expected is None:
        with pytest.raises(ValueError,match="1.44"):
            module.docker_api("GET","/info")
    else:
        module.docker_api("GET","/info");module.docker_api("GET","/info")
        assert calls==["/version",expected,expected]


def _new_supervisor(runtime,monkeypatch,scope,spec):
    from vibe_audit import adapters as adapters_module, lease as lease_module, request_rules as rules_module
    from vibe_audit.worker_entry import Supervisor
    monkeypatch.setitem(sys.modules,"adapters",adapters_module)
    monkeypatch.setitem(sys.modules,"lease",lease_module)
    monkeypatch.setitem(sys.modules,"request_rules",rules_module)
    cap=runtime.leases.issue(run_id=scope["run_id"],case_hash="case",threat_hash="threat",
                             manifest_hash=canonical_hash(scope),max_requests=25,ttl_seconds=5,max_seconds=30,
                             operation=spec["operation"],repetition=0,spec_hash=canonical_hash(spec))
    return Supervisor({"backend":"process_test","spec":spec,"manifest":scope,
                       "capability":{k:v for k,v in cap.items() if k!="renewal_token"},
                       "worker_id":"w","database_path":runtime.leases.database_path,
                       "database_url":runtime.leases.database_url,"broker_token":"tok-1"})


def test_supervisor_forward_delegates_to_target_transport_and_refuses_non_ascii_length(runtime,monkeypatch):
    from vibe_audit import target_transport as transport_module
    from vibe_audit.target_transport import TransportRefused
    from vibe_audit.worker_entry import BROKER_REFUSALS, NotSent, Unusable

    raw_listener=socket.socket()
    raw_listener.bind(("127.0.0.1",0))
    raw_listener.listen()
    port=raw_listener.getsockname()[1]
    replies=[
        "HTTP/1.1 200 OK\r\nContent-Length: ۱۲\r\nConnection: close\r\n\r\n123456789012".encode(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\nX-Deploy: v1\r\nConnection: close\r\n\r\nok",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    ]

    def serve_raw():
        for wire in replies:
            try:
                conn,_=raw_listener.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    conn.recv(4096)
                    conn.sendall(wire)
                except OSError:
                    pass

    threading.Thread(target=serve_raw,daemon=True).start()
    scope=manifest(f"http://127.0.0.1:{port}")
    spec={"operation":"http_case","cases":[case()],"run_id":scope["run_id"]}
    sup=_new_supervisor(runtime,monkeypatch,scope,spec)
    try:
        # Non-ASCII digit Content-Length ("۱۲", where str.isdigit() is True) is refused as invalid_length.
        with pytest.raises(Unusable) as non_ascii_exc:
            sup.forward("GET","/private",{},b"")
        assert (str(non_ascii_exc.value),non_ascii_exc.value.status_code)==("Response size denied",200)

        # Matching deployment_header returns the supervisor response shape.
        sup.manifest={**scope,"deployment_header":"X-Deploy","deployment_id":"v1"}
        ok=sup.forward("GET","/private",{},b"")
        assert ok=={"status_code":200,"body":"ok","complete":True,"peer_ip":"127.0.0.1","headers":{"Content-Type":"text/plain"}}

        # Missing deployment_header sets policy_blocked and deployment_changed before raising Unusable.
        with pytest.raises(Unusable) as dep_exc:
            sup.forward("GET","/private",{},b"")
        assert (str(dep_exc.value),dep_exc.value.status_code)==("Deployment identity changed or was not present",200)
        assert sup.policy_blocked=="Deployment identity changed or was not present"
        assert sup.deployment_changed is True

        # Every TransportRefused rule maps deterministically to NotSent (pre-send) or Unusable (post-send)
        # with the exact documented English refusal message.
        expected_pre_send={
            "invalid_allowed_ips":"Target address could not be resolved within the allowed IPs",
            "no_allowed_ips":"Target address could not be resolved within the allowed IPs",
            "refused_ip":"Target address could not be resolved within the allowed IPs",
            "dns_failed":"Target address could not be resolved within the allowed IPs",
            "unlisted_ip":"Target address could not be resolved within the allowed IPs",
            "revoked":"Egress revoked before the request was sent",
            "connect_timeout":"The request deadline passed before the request was sent",
            "connect_failed":"Target connection failed before the request was sent",
            "tls_untrusted":"The target's TLS certificate is not trusted for its host; supply its private CA as target_ca_pem.",
        }
        expected_post_send={
            "timeout":"Target response was incomplete",
            "protocol_error":"Target response was incomplete",
            "deployment_changed":"Deployment identity changed or was not present",
            "redirect":"Target answered with a redirect; redirects are never followed",
            "compressed":"Compressed response denied",
            "invalid_length":"Response size denied",
            "declared_too_large":"Response size denied",
            "body_too_large":"Incomplete or oversized response",
            "incomplete_body":"Incomplete or oversized response",
            "invalid_utf8":"Response body is not UTF-8",
        }
        assert {**expected_pre_send,**expected_post_send} == BROKER_REFUSALS
        pin_rules={"invalid_allowed_ips","no_allowed_ips","refused_ip","dns_failed","unlisted_ip"}
        for rule,expected_reason in expected_pre_send.items():
            if rule in pin_rules:
                monkeypatch.setattr(transport_module,"resolve_pinned_ip",
                                    lambda *a,r=rule,**k: (_ for _ in ()).throw(TransportRefused(r,delivered=False)))
            else:
                monkeypatch.setattr(transport_module,"resolve_pinned_ip",lambda *a,**k:"127.0.0.1")
                monkeypatch.setattr(transport_module,"send_pinned_request",
                                    lambda *a,r=rule,**k: (_ for _ in ()).throw(TransportRefused(r,delivered=False)))
            with pytest.raises(NotSent) as exc_info:
                sup.forward("GET","/private",{},b"")
            assert str(exc_info.value)==expected_reason
        monkeypatch.setattr(transport_module,"resolve_pinned_ip",lambda *a,**k:"127.0.0.1")
        for rule,expected_reason in expected_post_send.items():
            status=None if rule in {"timeout","protocol_error"} else 206
            monkeypatch.setattr(transport_module,"send_pinned_request",
                                lambda *a,r=rule,s=status,**k: (_ for _ in ()).throw(TransportRefused(r,delivered=True,status_code=s)))
            with pytest.raises(Unusable) as exc_info:
                sup.forward("GET","/private",{},b"")
            assert (str(exc_info.value),exc_info.value.status_code)==(expected_reason,status)
    finally:
        sup.lease.close()
        raw_listener.close()


def test_supervisor_forward_threads_the_manifests_target_ca_to_the_transport(runtime,monkeypatch):
    from vibe_audit import target_transport as transport_module
    from vibe_audit.target_transport import TransportRefused
    from vibe_audit.worker_entry import NotSent

    scope=manifest("http://127.0.0.1:9")
    spec={"operation":"http_case","cases":[case()],"run_id":scope["run_id"]}
    sup=_new_supervisor(runtime,monkeypatch,scope,spec)
    monkeypatch.setattr(transport_module,"resolve_pinned_ip",lambda *a,**k:"127.0.0.1")
    seen=[]
    def capture(*a,**k):
        seen.append(k.get("trusted_ca"))
        raise TransportRefused("connect_failed",delivered=False)
    monkeypatch.setattr(transport_module,"send_pinned_request",capture)
    try:
        # With no target_ca_pem in the manifest, forward leaves trusted_ca unset (None).
        with pytest.raises(NotSent):
            sup.forward("GET","/private",{},b"")
        # With one, forward threads that exact PEM to the transport as the per-target CA.
        ca="-----BEGIN CERTIFICATE-----\nMIIBprivateca\n-----END CERTIFICATE-----\n"
        sup.manifest={**scope,"target_ca_pem":ca}
        with pytest.raises(NotSent):
            sup.forward("GET","/private",{},b"")
        assert seen==[None,ca]
    finally:
        sup.lease.close()


def test_worker_runtime_and_supervisor_redaction_cover_bound_models_and_skip_reserved_settings(runtime,monkeypatch):
    from vibe_audit.worker_runtime import redact_credentials
    monkeypatch.setenv("VIBEAUDIT_OPENAI_API_KEY","sk-bound-openai")
    monkeypatch.setenv("VIBEAUDIT_EXTRA_MODEL","nim-bound/secret")
    monkeypatch.setenv("VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS","VIBEAUDIT_EXTRA_MODEL=https://llm.example")
    monkeypatch.setenv("VIBEAUDIT_DATA_DIR","/var/lib/vibeaudit")

    class EchoHandler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            if self.path=="/fixture":
                payload=json.dumps({"token":"sess/tok-1"}).encode("utf-8")
                ctype="application/json"
            else:
                payload=b"echo sk-bound-openai nim-bound\\/secret sess%2Ftok-1 /var/lib/vibeaudit"
                ctype="text/plain; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type",ctype)
            self.send_header("Content-Length",str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server=ThreadingHTTPServer(("127.0.0.1",0),EchoHandler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    scope={**manifest(f"http://127.0.0.1:{server.server_port}"),
           "auth_profiles":[{"id":"reserved","credential_env":"VIBEAUDIT_DATA_DIR"}],"models":[]}
    redacted=redact_credentials({"body":"leak sk-bound-openai and nim-bound%2Fsecret at /var/lib/vibeaudit"},scope)
    assert redacted=={"body":"leak [REDACTED_CREDENTIAL] and [REDACTED_CREDENTIAL] at /var/lib/vibeaudit"}

    c={"id":"C1","adapter":"http","method":"GET","path":"/private","identity":None,"headers":{},"body":None,"designed_by":"operator",
       "allowed_requests":[{"id":"login","phase":"setup","method":"GET","path":"/fixture","headers":{},"identity":None,"body":None}]}
    spec={"operation":"request_sequence","cases":[c],"run_id":scope["run_id"],
          "requests":[{"id":"login","case_id":"C1","method":"GET","path":"/fixture","identity":None,"headers":{},"body":None,
                       "capture_session":{"slot":"slot","json_field":"token"}},
                      {"id":"echo","case_id":"C1","method":"GET","path":"/private","identity":None,"headers":{},"body":None}]}
    sup=_new_supervisor(runtime,monkeypatch,scope,spec)
    try:
        # Auto-grant controller request prompts in-process while keeping LeaseStore and HTTP transport real.
        sup.emit=lambda value: (sup.grants[value["request_id"]].__setitem__(1,True),sup.grants[value["request_id"]][0].set()) if value.get("kind")=="request" else None
        first=sup.broker_request({"broker_token":"tok-1","case_id":"C1","method":"GET","path":"/fixture","identity":None,"headers":{},"body_b64":""})
        assert first["capture_success"] is True
        assert first["body"]=='{"token": "[REDACTED_CREDENTIAL]"}'
        out=sup.broker_request({"broker_token":"tok-1","case_id":"C1","method":"GET","path":"/private","identity":None,"headers":{},"body_b64":""})
        expected_body="echo [REDACTED_CREDENTIAL] [REDACTED_CREDENTIAL] [REDACTED_CREDENTIAL] /var/lib/vibeaudit"
        assert out["body"]==expected_body
        assert sup.broker_observations[1]["body"]==expected_body
        hashes=[r[0] for r in sup.lease._sql("SELECT result_hash FROM worker_dispatches ORDER BY rowid").fetchall()]
        assert hashes==[canonical_hash(first),canonical_hash(out)]
    finally:
        sup.lease.close()
        server.shutdown();server.server_close();thread.join(timeout=2)


@pytest.mark.parametrize("ttl",[5,10,14])
def test_a_docker_lease_ttl_that_one_worst_case_renewal_would_outlast_is_refused(tmp_path,ttl):
    # A PostgreSQL renewal can take 7 s at worst: a 2 s statement timeout, a 3 s reconnect and the 2 s retry. With four
    # renewals per TTL, one such failure leaves the lease unrenewed for ttl/2 + 7 s, which must stay under the TTL.
    with pytest.raises(WorkerBlocked,match="^Worker lease TTL must outlive one renewal at the lease database's worst case$"):
        WorkerRuntime(tmp_path,ttl_seconds=ttl)
    with pytest.raises(WorkerBlocked,match="^Worker lease TTL must outlive one renewal at the lease database's worst case$"):
        WorkerRuntime({"work_root":str(tmp_path),"backend":"docker","ttl_seconds":ttl})


def test_the_default_docker_lease_ttl_and_one_above_the_bound_are_accepted(tmp_path):
    for runtime in (WorkerRuntime(tmp_path/"default"),WorkerRuntime(tmp_path/"bound",ttl_seconds=15)):
        assert runtime.ttl>14
        runtime.leases.close()


async def test_cancel_during_grant_prevents_dispatch(runtime, target):
    origin, seen = target
    cancelled = asyncio.Event()

    async def cancel_in_hook(**_):
        cancelled.set()

    result = await runtime.run_case(manifest(origin), case(), cancel_event=cancelled, request_hook=cancel_in_hook)
    assert cancelled.is_set()
    assert seen == [] and result["status"] != "pass"


async def test_cancel_interrupts_stalled_grant(runtime, target):
    origin, seen = target
    entered, stop, released = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def pending(**_):
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            released.set()

    task = asyncio.create_task(runtime.run_case(manifest(origin), case(), cancel_event=stop, request_hook=pending))
    try:
        await asyncio.wait_for(entered.wait(), 10)
        stop.set()
        await asyncio.wait_for(released.wait(), 3)
        result = await asyncio.wait_for(task, 10)
        assert result["status"] != "pass" and not seen
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
