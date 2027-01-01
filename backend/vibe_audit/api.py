from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
import time
from collections import deque
from contextlib import aclosing, asynccontextmanager
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError, StarletteHTTPException
from pydantic import ValidationError

from .diagnostics import note_failure
from .domain import Budget, ModelProfile, RunInput
from .messages import PATTERNS, STATUS_ZH, ZH, zh
from .policy import PolicyError
from .progress import ProgressFeed
from .reporting import REPORT_LANGUAGES, report_markdown, report_sarif, report_summary
from .service import Engine
from .settings import DEFAULT_CONSOLE_ORIGINS, ROOT, Settings, startup_token_strong  # noqa: F401  (startup_token_strong: kept for callers)
from .store import ControllerBusy, RunConflict, RunNotFound, Store

LIMITATIONS=[
    "Demo uses synthetic reviewers and fixtures, not real model or target validation.",
    "Live runs require PostgreSQL, three configured models and explicit target IP authorization.",
    "External scanner integrations require a provisioned isolated worker; absent tools never count as passed.",
    "Only observable executed cases are assessed; missing fixtures, identity proof or effect collectors are inconclusive.",
    "Local-only model mode currently requires loopback IP endpoints; a local proxy's upstream behavior is outside this process's control.",
]
# The same limitations in Traditional Chinese, in the same order, for the console's Chinese interface.
LIMITATIONS_ZH=[
    "示範使用合成審查員與 fixture，並非真實模型或目標的驗證。",
    "實際評估需要 PostgreSQL、三個已設定的模型，以及明確授權的目標 IP。",
    "外部掃描器整合需要已佈建的隔離 worker；缺少的工具絕不算作通過。",
    "只評估可觀測且已執行的案例；缺少 fixture、身分證明或副作用收集器時判為證據不足。",
    "僅本地模型模式目前要求 loopback IP 端點；本地代理對上游的行為不在此程序的控制範圍內。",
]
SESSION_SECONDS=28800
SESSION_IDLE_SECONDS=3600
MAX_SESSIONS=8
MAX_STREAMS_PER_SESSION=8
MAX_STREAMS_TOTAL=32
# An open progress stream with nothing new still wakes this often: to send a heartbeat, notice its session ended, and
# read once in case a write told no one.
HEARTBEAT_SECONDS=15
# The largest event sequence number a run can hold: events.seq is an INTEGER column, 32 bits on PostgreSQL.
MAX_EVENT_CURSOR=2**31-1
# Each wrong startup token in the last window slows the next wrong answer; the right token is never held back,
# so another local process cannot lock the operator out. Guessing resistance comes from the token's entropy.
TOKEN_FAILURE_WINDOW,TOKEN_FAILURE_DELAY,TOKEN_FAILURE_DELAY_MAX=60,0.25,5.0
SECURITY_HEADERS={"X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Cache-Control":"no-store","Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"}


# The refusal names it in words; a test checks the two agree.
MAX_JSON_DEPTH=32


def json_body(raw:bytes):
    """A route's own request body as JSON, refused with a 400 when it nests past MAX_JSON_DEPTH: deep enough, json.loads
    raises RecursionError instead of a ValueError the route answers. Malformed JSON still raises ValueError, and so
    does a body that is not UTF-8 (an optional BOM aside, as json.loads allowed): given bytes, json.loads would also
    read UTF-16 and UTF-32, whose bytes do not count the way the text does."""
    text=raw.decode("utf-8-sig")
    depth,in_string,escaped=0,False,False
    for char in text:
        if in_string:
            if escaped:
                escaped=False
            elif char=="\\":
                escaped=True
            elif char=='"':
                in_string=False
        elif char=='"':
            in_string=True
        elif char in "[{":
            depth+=1
            if depth>MAX_JSON_DEPTH:
                raise HTTPException(400,"The request body nests JSON deeper than 32 levels")
        elif char in "]}":
            depth-=1
    return json.loads(text)


def problem(detail,status_code,headers=None,detail_zh=None):
    """An error response: `detail` is the stable English text, `detail_zh` the console's Chinese wording when there is one.
    A caller that assembles `detail` from several messages passes their Chinese wording itself."""
    body={"detail":detail}
    if (chinese:=detail_zh if detail_zh is not None else zh(detail)) is not None:
        body["detail_zh"]=chinese
    return JSONResponse(body,status_code=status_code,headers=headers)


def validation_reason(error):
    """One pydantic error as the message the model raised: a validator's ValueError reads "Value error, <message>" in
    `msg`, and only <message> is in the table of Chinese wordings, so it is taken from the exception itself."""
    raised=(error.get("ctx") or {}).get("error")
    if error.get("type")=="value_error" and isinstance(raised,ValueError):
        return str(raised)
    return str(error.get("msg",""))


def clock():
    """Session timing; tests replace this, not time.monotonic, which the event loop also reads."""
    return time.monotonic()


async def pause(seconds):
    await asyncio.sleep(seconds)


class _Console:
    """What every route shares: the store and engine, the session table, the trusted origins and hosts, the source roots,
    and the checks each request passes (host, origin, body size, session cookie with its CSRF token)."""

    def __init__(self,settings,store,engine,testing):
        self.store=store
        self.engine=engine
        self.progress=ProgressFeed(store,engine)
        self.sessions={}
        self.active_streams=0
        self.session_streams:dict[str,int]={}
        self.token_failures=deque()
        # Wrong guesses wait in turn, so parallel requests cannot share one delay.
        self.token_gate=asyncio.Lock()
        self.fixed_token=settings.fixed_token
        self.allowed_origins=set(settings.console_origins)
        if testing:
            self.allowed_origins.add("http://testserver")
        # A live target must not be any address this console answers on, the defaults included.
        engine.console_origins=self.allowed_origins|DEFAULT_CONSOLE_ORIGINS
        self.allowed_hosts={s.split("://",1)[1] for s in self.allowed_origins}
        self.source_roots=list(settings.source_roots)

    def current_session(self,request):
        # Cookies are not isolated by port, so any service on this host that the browser visits receives
        # this one. The CSRF token stays in the page's port-scoped storage: every request needs both.
        sid=request.cookies.get("vibeaudit_session","")
        session=self.sessions.get(sid)
        moment=clock()
        if not session or session["expires"]<moment or session["last_seen"]+SESSION_IDLE_SECONDS<moment:
            self.sessions.pop(sid,None)
            return None
        return session

    def csrf_matches(self,request,session):
        return secrets.compare_digest(request.headers.get("x-csrf-token","").encode(),session["csrf"].encode())

    def acquire_stream(self,sid:str)->bool:
        if self.active_streams>=MAX_STREAMS_TOTAL or self.session_streams.get(sid,0)>=MAX_STREAMS_PER_SESSION:
            return False
        self.active_streams+=1
        self.session_streams[sid]=self.session_streams.get(sid,0)+1
        return True

    def release_stream(self,sid:str)->None:
        self.active_streams=max(0,self.active_streams-1)
        remaining=self.session_streams.get(sid,0)-1
        if remaining>0:
            self.session_streams[sid]=remaining
        else:
            self.session_streams.pop(sid,None)

    async def guard(self,request):
        if request.headers.get("host","") not in self.allowed_hosts:
            return problem("Untrusted Host",403)
        req_origin=request.headers.get("origin")
        if req_origin and req_origin.rstrip("/") not in self.allowed_origins:
            return problem("Untrusted Origin",403)
        if request.headers.get("sec-fetch-site") in {"cross-site","same-site"}:
            return problem("Cross-site access denied",403)
        try:
            declared_length=int(request.headers.get("content-length","0"))
            if declared_length<0:
                raise ValueError
        except ValueError:
            return problem("Invalid Content-Length",400)
        if declared_length>512*1024:
            return problem("Request body too large",413)
        if request.method in {"POST","PUT","PATCH"}:
            body=bytearray()
            async for chunk in request.stream():
                if len(body)+len(chunk)>512*1024:
                    return problem("Request body too large",413)
                body.extend(chunk)
            request._body=bytes(body)
        if request.url.path.startswith("/api/") and request.url.path!="/api/session":
            session=self.current_session(request)
            if not session:
                return problem("Local session required",401)
            # Reads need the token too: the cookie alone would expose evidence, reports and settings.
            if not self.csrf_matches(request,session):
                return problem("CSRF token required",403)
        return None

    def require_session(self,request:Request):
        """The routes' own check, independent of the middleware's path-prefix test: a route the middleware
        does not cover, or a router mounted elsewhere, still needs the session cookie and its CSRF token."""
        session=self.current_session(request)
        if not session or not self.csrf_matches(request,session):
            raise HTTPException(401,"Local session required")
        session["last_seen"]=clock()
        request.state.session=session
        # Audit records name the session that acted, by a fingerprint that cannot be replayed as a cookie.
        request.state.actor="local_operator:"+session["fingerprint"]
        return session


def _error_handlers(app,console):
    """The request guard as middleware, and the error shapes every route shares."""
    @app.middleware("http")
    async def security(request:Request,call_next):
        try:
            response=await console.guard(request)
            if response is None:
                response=await call_next(request)
        except Exception as exc:
            # Caught here rather than left to Starlette, which would answer without these headers and raise it on to
            # the server to log with its message. The log gets the route's template, not the path's values, and
            # note_failure keeps only the exception's type and code locations; the response says nothing of either.
            route=request.scope.get("route")
            note_failure(f"{request.method} {getattr(route,'path','unmatched route')}",exc)
            response=problem("The workbench hit an unexpected error; its type and location are in this machine's log",500)
        # Rejections carry the same headers as the responses they replace.
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request,exc):
        return problem(exc.detail,exc.status_code,exc.headers)

    @app.exception_handler(PolicyError)
    async def policy_error(request,exc):
        return problem(str(exc),409)

    @app.exception_handler(ControllerBusy)
    async def controller_busy(request,exc):
        # A database restart let another process take the controller lock: this one must not act on the runs.
        return problem(str(exc),409)

    @app.exception_handler(RunConflict)
    async def run_conflict(request,exc):
        # Another save overtook the copy this action changed; nothing of this action was stored.
        return problem(str(exc),409)

    @app.exception_handler(RunNotFound)
    async def not_found(request,exc):
        return problem("Run or artifact not found",404)

    @app.exception_handler(ValidationError)
    async def invalid(request,exc):
        # A derived manifest (such as a retest's) can fail validation; that is the caller's input, not a crash.
        reasons=[validation_reason(e)[:200] for e in exc.errors()[:5]]
        # Each reason is a message of its own in the table; the label's wording comes from the table too.
        chinese=zh("Invalid run configuration: "+"；".join(zh(reason) or reason for reason in reasons))
        return problem("Invalid run configuration: "+"; ".join(reasons),422,detail_zh=chinese)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request,exc):
        # A rejected body keeps FastAPI's errors as {type, loc, msg}, which the console turns into "field: reason";
        # the Chinese wording reads the same way, each reason from the table, and is left out when none has an entry. A
        # key the body should not have is sent text as well, so the last part of its loc reads <extra field> instead.
        errors=[{**error,"loc":(*error["loc"][:-1],"<extra field>")} if error.get("type")=="extra_forbidden" and error.get("loc") else error
                for error in exc.errors()]
        reasons=[(".".join(str(part) for part in error.get("loc",()) if part!="body"),validation_reason(error)) for error in errors]
        # Only where and why: FastAPI's `input` is what was sent (the whole body when a model validator rejects it),
        # and `ctx` the validator's context, either of which can hand a credential straight back.
        body={"detail":jsonable_encoder([{key:error[key] for key in ("type","loc","msg") if key in error} for error in errors])}
        if any(zh(reason) is not None for _,reason in reasons):
            body["detail_zh"]="；".join(f"{field}：{zh(reason) or reason}" if field else zh(reason) or reason for field,reason in reasons)
        return JSONResponse(body,status_code=422)


def _session_routes(app,api,console):
    """Opening a session with the startup token (or proving one with its CSRF token), and ending sessions."""
    @app.get("/api/session")
    async def session(request:Request):
        startup=request.headers.get("x-vibeaudit-token","")
        moment=clock()
        while console.token_failures and console.token_failures[0]<moment-TOKEN_FAILURE_WINDOW:
            console.token_failures.popleft()
        if startup and not secrets.compare_digest(startup.encode(),app.state.session_token.encode()):
            async with console.token_gate:
                console.token_failures.append(moment)
                await pause(min(TOKEN_FAILURE_DELAY_MAX,TOKEN_FAILURE_DELAY*len(console.token_failures)))
            return problem("Startup token required: open the URL printed when the local service started",401)
        session=console.current_session(request)
        # Tabs share the cookie. A valid launcher token lets a new tab join the live session;
        # a reload must prove it with its stored CSRF token. Keep the original absolute expiry.
        if session and (startup or console.csrf_matches(request,session)):
            session["last_seen"]=moment
            return {"csrf_token":session["csrf"],"mode":"local","limitations":LIMITATIONS,"limitations_zh":LIMITATIONS_ZH}
        if not startup:
            return problem("Startup token required: open the URL printed when the local service started",401)
        for sid in [sid for sid,entry in console.sessions.items() if entry["expires"]<moment or entry["last_seen"]+SESSION_IDLE_SECONDS<moment]:
            del console.sessions[sid]
        # The startup token can open console.sessions until the process restarts, but never more than a few at once.
        while len(console.sessions)>=MAX_SESSIONS:
            del console.sessions[min(console.sessions,key=lambda key:console.sessions[key]["last_seen"])]
        sid=secrets.token_urlsafe(32)
        console.sessions[sid]={"csrf":secrets.token_urlsafe(32),"expires":moment+SESSION_SECONDS,"last_seen":moment,
                       "fingerprint":hashlib.sha256(sid.encode()).hexdigest()[:12]}
        response=JSONResponse({"csrf_token":console.sessions[sid]["csrf"],"mode":"local","limitations":LIMITATIONS,"limitations_zh":LIMITATIONS_ZH})
        secure_cookie=request.url.scheme=="https" or all(o.startswith("https://") for o in console.allowed_origins)
        response.set_cookie("vibeaudit_session",sid,httponly=True,samesite="strict",secure=secure_cookie,max_age=SESSION_SECONDS)
        return response

    @api.post("/session/logout")
    async def logout(request:Request):
        """End this session, or with {"all": true} every session. Ending every session also replaces a generated
        startup token (a configured VIBEAUDIT_SESSION_TOKEN stays until the operator changes it and restarts)."""
        raw=await request.body()
        try:
            body=json_body(raw) if raw else {}
        except ValueError:
            body={}
        everything=isinstance(body,dict) and body.get("all") is True
        rotated=False
        if everything:
            console.sessions.clear()
            if not console.fixed_token:
                app.state.session_token=secrets.token_urlsafe(32)
                app.state.announce_token(app.state.session_token)
                rotated=True
        else:
            console.sessions.pop(request.cookies.get("vibeaudit_session",""),None)
        response=JSONResponse({"ended":"all" if everything else "this","startup_token_rotated":rotated})
        response.delete_cookie("vibeaudit_session")
        return response


def _meta_routes(app,api,console):
    """The schema, the message table and the tool and runtime inventory."""
    @api.get("/openapi.json",include_in_schema=False)
    async def openapi_schema():
        return app.openapi()

    @api.get("/messages")
    async def messages():
        # The console reads the engine's fixed messages in Chinese with the same table the API and reports use.
        return {"exact":ZH,"status":STATUS_ZH,"patterns":[list(pair) for pair in PATTERNS]}

    @api.get("/capabilities")
    async def capabilities(profile: str = "default"):
        # The inventory must describe the runtime profile a run may actually configure,
        # not permanently the default one; an unprovisioned name reports unavailable.
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}",profile):
            raise HTTPException(status_code=422,detail="Invalid runtime profile ID")
        from .adapters import tool_capabilities
        runtime={"postgres":console.store.postgres,"demo_available":True,"source_roots":[str(p) for p in console.source_roots],"profile":profile}
        tools=tool_capabilities()
        worker=None
        try:
            from .worker_runtime import WorkerBlocked,WorkerRuntime,load_config
            worker=WorkerRuntime(load_config(profile))
            runtime.update(await worker.capabilities())
            tools=await worker.tool_inventory()
        except WorkerBlocked as exc:
            # load_config's messages are fixed local text: an unprovisioned profile
            # must not be reported as a generic infrastructure failure.
            runtime.update(available=False,isolation="unavailable",reason=str(exc))
        except Exception as exc:
            # Includes an unreachable lease database: the inventory reports it instead of failing.
            note_failure(f"capabilities of runtime profile {profile}",exc)
            runtime.update(available=False,isolation="unavailable",reason="Configure the Linux isolated worker profile")
        finally:
            if worker:
                worker.leases.close()
        return {"tools":tools,"runtime":runtime,"limitations":LIMITATIONS,"limitations_zh":LIMITATIONS_ZH}


def _run_routes(api,console):
    """Runs: inventory, creation, reads, the operator actions, the progress stream, evidence and reports."""
    @api.get("/runs")
    async def list_runs():
        # The inventory carries each run's summary; events, findings and evidence records come with the run itself.
        return {"runs":await asyncio.to_thread(console.store.summaries)}

    @api.post("/runs",status_code=201)
    async def create_run(data:RunInput):
        if data.mode=="live":
            path=Path(data.source_path).resolve()
            if not any(path==root or path.is_relative_to(root) for root in console.source_roots):
                raise HTTPException(403,"Source directory is outside configured VIBEAUDIT_SOURCE_ROOTS")
            # The run keeps the path that was checked: a later scan reads it literally, so a ".." after a link
            # that is swapped for a directory cannot lead outside the roots.
            data=data.model_copy(update={"source_path":str(path)})
        return await asyncio.to_thread(console.engine.create,data)

    @api.get("/runs/{run_id}")
    async def get_run(run_id:str):
        # Database reads run off the event loop, so a slow database stalls one request, not every other one.
        run=await asyncio.to_thread(console.store.get,run_id)
        return {**run,"report_summary":report_summary(run)}

    # The database work of an action (settling what a lost attempt left behind, the checks, the save) runs off the event
    # loop: against an unreachable database it waits out the connect timeout, and the console keeps serving meanwhile.
    # Only registering an attempt, and changing a live attempt's in-memory copy, happen on the loop.
    @api.post("/runs/{run_id}/start")
    async def start(run_id:str):
        return await console.engine.begin(console.engine.prepare_start,run_id)

    @api.post("/runs/{run_id}/cancel")
    async def cancel(run_id:str):
        return await console.engine.stop(run_id)

    @api.post("/runs/{run_id}/delete")
    async def delete(run_id:str):
        # Removes the run, its events, trace, evidence files and lease journal; refused while it runs or is retested.
        return await asyncio.to_thread(console.engine.delete,run_id)

    @api.post("/runs/{run_id}/resume")
    async def resume(run_id:str):
        return await console.engine.begin(console.engine.prepare_start,run_id,True)

    @api.post("/runs/{run_id}/approve-cases")
    async def approve_cases(run_id:str,request:Request):
        """The operator approves the exact sealed case set (its gate receipt) the workbench showed."""
        try:
            body=json_body(await request.body())
            receipt=body["receipt"] if isinstance(body,dict) else None
            # The model-designed cases whose oracle the operator checked; the engine checks each names one of them.
            oracle_checked=body.get("oracle_checked",[]) if isinstance(body,dict) else []
        except (KeyError,TypeError,ValueError):
            receipt=None
        if not isinstance(receipt,str):
            raise HTTPException(422,"Approve with the receipt of the cases you reviewed")
        if not isinstance(oracle_checked,list):
            raise HTTPException(422,"oracle_checked lists the IDs of the model-designed cases whose oracle you checked")
        return await console.engine.begin(console.engine.prepare_approved,run_id,receipt,request.state.actor,oracle_checked)

    @api.get("/runs/{run_id}/events")
    async def events(run_id:str,request:Request):
        # An unknown run is a 404 before the stream starts; the summary is the cheapest read that says so.
        await asyncio.to_thread(console.store.summary,run_id)
        try:
            # An event's seq is an INTEGER column, 32 bits on PostgreSQL; a larger cursor would overflow SQLite's bound
            # parameter mid-stream, so it reads as having seen every event there can be.
            cursor=min(max(0,int(request.headers.get("last-event-id","0"))),MAX_EVENT_CURSOR)
        except ValueError:
            cursor=0
        sid=request.cookies.get("vibeaudit_session","")
        if not console.acquire_stream(sid):
            raise HTTPException(429,"Too many active event streams")
        async def stream():
            try:
                async with aclosing(console.progress.follow(run_id,cursor,HEARTBEAT_SECONDS)) as updates:
                    async for update in updates:
                        # Recheck the session before sending each batch, including an idle heartbeat.
                        if console.current_session(request) is None:
                            yield "event: expired\ndata: {}\n\n"
                            return
                        if await request.is_disconnected():
                            return
                        for event in update.events:
                            yield f"id: {event['seq']}\nevent: progress\ndata: {json.dumps(event,ensure_ascii=False)}\n\n"
                        if update.ended:
                            yield "event: done\ndata: {}\n\n"
                            return
                        if not update.events:
                            yield ": heartbeat\n\n"
            finally:
                console.release_stream(sid)
        return StreamingResponse(stream(),media_type="text/event-stream")

    @api.get("/runs/{run_id}/evidence/{artifact_id}")
    async def evidence(run_id:str,artifact_id:str):
        run=await asyncio.to_thread(console.store.get,run_id)
        record=next((a for a in run["artifacts"] if a["id"]==artifact_id),None)
        if not record:
            raise HTTPException(404,"Evidence not found in this run")
        try:
            return await asyncio.to_thread(console.store.evidence,record,run_id)
        except (ValueError,OSError):
            raise HTTPException(409,"Evidence integrity check failed") from None

    @api.get("/runs/{run_id}/report")
    async def report(run_id:str,format:str="json",lang:str="en"):
        # lang only changes the Markdown report's wording; JSON and SARIF are data for other tools.
        if lang not in REPORT_LANGUAGES:
            raise HTTPException(400,"Choose lang en or zh-Hant")
        run=await asyncio.to_thread(console.store.get,run_id)
        def verify():
            for artifact in run["artifacts"]:
                console.store.evidence(artifact,run_id)
        try:
            await asyncio.to_thread(verify)
        except (ValueError,OSError):
            raise HTTPException(409,"Report blocked: evidence integrity failure") from None
        if format=="markdown":
            return PlainTextResponse(report_markdown(run,lang,evidence_checked=True),media_type="text/markdown")
        if format=="sarif":
            return report_sarif(run,evidence_checked=True)
        if format!="json":
            raise HTTPException(400,"Choose json, markdown or sarif")
        return {**run,"report_summary":report_summary(run,evidence_checked=True)}


def _probe_route(api,console):
    """A model endpoint probe under an explicit budget, metered by the same rules as a run's answers."""
    @api.post("/models/probe")
    async def model_probe(request:Request):
        from .answers import ModelAnswers,ProbeDenied
        from .providers import ProviderError
        try:
            body=json_body(await request.body())
            if not isinstance(body,dict):
                raise ValueError
            profile=ModelProfile.model_validate(body["profile"]).model_dump()
            budget=Budget.model_validate(body["budget"]).model_dump()
        except (KeyError,TypeError,ValueError):
            raise HTTPException(422,"A valid profile and explicit probe budget are required") from None
        origins=body.get("allowed_model_origins",[])
        if not isinstance(origins,list) or not all(isinstance(item,str) for item in origins):
            raise HTTPException(422,"allowed_model_origins must list origin strings")
        policy={"data_policy":body.get("data_policy"),"allowed_model_origins":origins}
        try:
            return await ModelAnswers.for_probe(profile,budget,policy,console.engine.model_port).probe(profile)
        except ProviderError as exc:
            return JSONResponse({"available":False,"status":"blocked","code":exc.code,"detail":str(exc),"usage":exc.usage},status_code=409)
        except ProbeDenied as exc:
            return JSONResponse({"available":False,"status":"blocked","code":"request_denied","detail":str(exc),"usage":exc.usage},status_code=409)


def _frontend_route(app):
    """The built console, with API paths kept out of it."""
    @app.get("/{path:path}")
    async def frontend(path:str):
        # A mistyped API call must fail as an API error, not succeed with the workbench HTML.
        if path=="api" or path.startswith("api/"):
            return problem("Not Found",404)
        dist=ROOT/"frontend"/"dist"
        candidate=(dist/path).resolve()
        if candidate.is_relative_to(dist.resolve()) and candidate.is_file():
            return FileResponse(candidate)
        if (dist/"index.html").exists():
            return FileResponse(dist/"index.html")
        return PlainTextResponse("Frontend not built. Run npm ci && npm run build in frontend, then reload.",status_code=503)


def create_app(data_dir=None, database_url=None, testing=False, session_token=None, settings=None):
    """The API, from the settings given or from the environment (the arguments win over it)."""
    # Every local process can reach loopback, so only the operator's startup token opens a new session.
    settings=settings or Settings.from_environ(data_dir=data_dir,database_url=database_url,session_token=session_token)
    store=Store(settings.data_dir,settings.database_url)
    console=_Console(settings,store,Engine(store,settings.database_url,run_retention_days=settings.run_retention_days),testing)

    @asynccontextmanager
    async def lifespan(app):
        yield
        for run_id,task in list(console.engine.tasks.items()):
            if not task.done():
                # On the loop, as any change to a live attempt's copy; one that fails does not keep the rest from
                # stopping, or the unsaved final states below from being saved.
                try:
                    await console.engine.cancel_attempt(run_id)
                except Exception as exc:
                    note_failure(f"run {run_id} cancel at shutdown",exc)
        pending=[task for task in console.engine.tasks.values() if not task.done()]
        if pending:
            await asyncio.gather(*pending,return_exceptions=True)
        # A finished attempt whose last save failed is saved now, or a restart would close it as interrupted.
        await asyncio.to_thread(console.engine.flush_unsaved)
        console.engine.close_runtimes()
        console.store.close()

    # The schema is served behind the session; a Swagger page could not load its assets under this CSP.
    # The schema route is added under the session-checked router below; FastAPI's own would skip its dependencies.
    app=FastAPI(title="Vibe Audit",version="0.2.3",lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
    app.state.store=console.store
    app.state.engine=console.engine
    app.state.progress=console.progress
    app.state.session_token=settings.session_token
    # __main__ replaces this to print the full workbench URL when logout of every session issues a new token.
    app.state.announce_token=lambda token:print(f"Vibe Audit: every session ended; new startup token in URL fragment #token={token}",flush=True)
    app.state.sessions=console.sessions

    api=APIRouter(prefix="/api",dependencies=[Depends(console.require_session)])
    from .workspace_api import workspace_router
    app.include_router(workspace_router(store,console.engine,console.source_roots,session=console.require_session))
    from .calibration_api import calibration_router
    app.include_router(calibration_router(store,console.engine,session=console.require_session,streams=console,
                                      heartbeat=lambda:HEARTBEAT_SECONDS,max_cursor=MAX_EVENT_CURSOR))
    _error_handlers(app,console)
    _session_routes(app,api,console)
    _meta_routes(app,api,console)
    _run_routes(api,console)
    _probe_route(api,console)
    app.include_router(api)
    _frontend_route(app)
    return app
