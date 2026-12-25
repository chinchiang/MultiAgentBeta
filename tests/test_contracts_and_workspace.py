import asyncio
import copy
import json
import os
from pathlib import Path
import uuid

import pytest
from fastapi.testclient import TestClient

from vibe_audit.api import create_app
from vibe_audit.contracts import ChallengeItem, complete_requirements, verify_source_references
from vibe_audit.domain import RunInput, new_run
from vibe_audit.policy import PolicyError, sealed
from vibe_audit.service import Engine
from vibe_audit.staging import discard_staging, stage_source, verify_staging
from vibe_audit.store import RunConflict, RunNotFound, Store, placeholders


@pytest.fixture(autouse=True)
def private_store(monkeypatch):
    # create_app falls back to this variable, and integration runs point it at the shared test database.
    monkeypatch.delenv("VIBEAUDIT_DATABASE_URL",raising=False)


async def demo(store):
    engine=Engine(store)
    run=engine.create(RunInput(name="Contract and graph integration"))
    engine.start(run["id"])
    await engine.tasks[run["id"]]
    result=store.get(run["id"])
    assert result["stage"]=="complete",result.get("error")
    return engine,result


def test_source_claims_need_exact_frozen_evidence():
    source={"files":[{"path":"app.py","content":"def load():\n    return tenant_id\n"}]}
    verify_source_references([{"file":"app.py","line":2,"quote":"return tenant_id"}],source)
    for ref in ({"file":"other.py","line":2,"quote":"return tenant_id"},
                {"file":"app.py","line":1,"quote":"return tenant_id"},
                {"file":"../app.py","line":2,"quote":"return tenant_id"},
                # A couple of characters occur on almost any line and locate nothing.
                {"file":"app.py","line":2,"quote":"t"},{"file":"app.py","line":2,"quote":"ret  "}):
        with pytest.raises(ValueError):
            verify_source_references([ref],source)


def test_a_challenge_must_carry_evidence_content():
    """An empty challenge would inflate the record without saying anything."""
    assert ChallengeItem(finding_id="F-1",counterevidence="The sealing hash already covers this file.").counterevidence
    assert ChallengeItem(finding_id="F-1",missing_evidence="No control execution was recorded.").missing_evidence
    for empty in [{}, {"counterevidence":"   "}, {"missing_evidence":""}]:
        with pytest.raises(ValueError):
            ChallengeItem(finding_id="F-1",**empty)


def test_model_cannot_claim_operator_requirements_or_change_supplied_rules():
    model={"requirements":[{"id":"R1","statement":"tenant isolation","threat_ids":[],"source_kind":"operator","source":"model assertion","standard_ids":[]}],
           "threats":[{"id":"T1","requirement_id":"R1","invariant":"tenant isolation"}]}
    result=complete_requirements(model,[])
    assert result[0]["source_kind"]=="derived"
    assert result[0]["threat_ids"]==["T1"]
    with pytest.raises(ValueError,match="changed"):
        complete_requirements(model,[{"id":"R1","statement":"a different operator policy","source":"owner","source_kind":"operator"}])


async def test_supplied_requirement_without_kind_must_still_be_mapped(tmp_path):
    supplied=RunInput(name="Supplied requirements",requirements=[{"id":"R-OWNER","statement":"Only tenant members read invoices","source":"owner"},
                                                                {"id":"R-SPEC","statement":"Sessions expire","source":"spec 4.2","source_kind":"specification"}])
    assert [r.source_kind for r in supplied.requirements]==["operator","specification"]
    store=Store(tmp_path)
    engine=Engine(store)
    run=engine.create(supplied)
    engine.start(run["id"])
    await engine.tasks[run["id"]]
    result=store.get(run["id"])
    assert result["status"]=="blocked" and result["stage"]=="threat_model"
    assert "has not been mapped" in result["error"]
    store.close()


def test_scanner_snapshot_raw_secret_stays_private_and_detects_added_files(tmp_path):
    source=tmp_path/"source"
    source.mkdir()
    (source/"app.py").write_text("value = input()\n")
    (source/".env").write_text("SYNTHETIC_SECRET=sentinel-local-fixture\n")
    (source/".semgrepignore").write_text("*\n")
    record=stage_source(str(source),tmp_path/"private")
    assert ".semgrepignore" in record["omitted"]
    assert (Path(record["path"])/".env").read_text().startswith("SYNTHETIC_SECRET=")
    assert verify_staging(record)
    (Path(record["path"])/"injected.py").write_text("print('unreviewed')")
    assert not verify_staging(record)


@pytest.mark.skipif(os.name!="posix",reason="POSIX modes and umask")
def test_scanner_staging_copy_stays_traversable_under_a_strict_umask(tmp_path):
    # The scanner container runs as another user; a directory the umask narrowed to 0700 would hide every file
    # below it and the scan would look clean.
    source=tmp_path/"source"
    (source/"pkg"/"deep").mkdir(parents=True)
    (source/"pkg"/"deep"/"app.py").write_text("value = input()\n")
    (source/"top.py").write_text("value = input()\n")
    previous=os.umask(0o077)
    try:
        record=stage_source(str(source),tmp_path/"private")
    finally:
        os.umask(previous)
    copy=Path(record["path"])
    for directory in (copy,copy/"pkg",copy/"pkg"/"deep"):
        assert directory.stat().st_mode & 0o777==0o755, directory
    for staged in (copy/"top.py",copy/"pkg"/"deep"/"app.py"):
        assert staged.stat().st_mode & 0o777==0o444, staged
    assert (tmp_path/"private").stat().st_mode & 0o777==0o700
    assert discard_staging(record,tmp_path/"private")


def test_scanner_staging_keeps_build_output_holding_source_apart_from_what_it_skips_by_design(tmp_path):
    # Scanners never read a directory skipped by name; one a build writes into that holds source is a gap, not a limit.
    source=tmp_path/"source"
    for relative,content in [("app.py","value = input()\n"),("src/build/hidden.py","eval(input())\n"),
                             ("dist/bundle.js","eval(x)\n"),("build/logo.png","PNG"),("node_modules/lib/index.js","x\n")]:
        (source/relative).parent.mkdir(parents=True,exist_ok=True)
        (source/relative).write_text(content)
    record=stage_source(str(source),tmp_path/"private")
    assert [entry["path"] for entry in record["files"]]==["app.py"]
    assert sorted(record["skipped_source"])==["dist/","src/build/"]
    assert "build/" in record["omitted"] and "node_modules/" in record["omitted"]
    assert not set(record["skipped_source"])&set(record["omitted"])
    assert discard_staging(record,tmp_path/"private")


def test_scanner_staging_keeps_a_second_copy_without_the_secret_files(tmp_path):
    # semgrep and OSV read the copy without them: a scanner the repository subverts can only carry out what it reads.
    source=tmp_path/"source"
    files={"app.py":"value = input()\n","requirements.txt":"requests==2.0\n",".env":"DB_PASSWORD=synthetic\n",
           "keys/id_rsa":"KEY","certs/server.pem":"PEM","credentials/db.json":"{}",".aws/config":"[default]\n",
           "config/settings.py":"DEBUG = False\n"}
    for relative,content in files.items():
        (source/relative).parent.mkdir(parents=True,exist_ok=True)
        (source/relative).write_text(content)
    private=tmp_path/"private"
    record=stage_source(str(source),private)
    full,public=Path(record["path"]),Path(record["public_path"])
    assert public.parent==full.parent==private.absolute() and public!=full
    secret={".env","keys/id_rsa","certs/server.pem","credentials/db.json",".aws/config"}
    assert sorted(record["withheld"])==sorted(secret)
    staged=lambda root:sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    assert staged(full)==sorted(files)
    assert staged(public)==sorted(set(files)-secret)
    assert all((public/name).read_bytes()==(full/name).read_bytes() for name in staged(public))
    if os.name=="posix":
        assert public.stat().st_mode & 0o777==0o755
    assert verify_staging(record)
    # Either copy changed, a secret file put into the one without them, or a record without that copy: not verified.
    (public/".env").write_text("DB_PASSWORD=synthetic\n")
    assert not verify_staging(record)
    (public/".env").unlink()
    assert verify_staging(record)
    assert not verify_staging({k:v for k,v in record.items() if k!="public_path"})
    assert discard_staging(record,private)
    assert not full.exists() and not public.exists()


def test_a_failed_intake_leaves_neither_copy_behind(tmp_path):
    source=tmp_path/"source"
    source.mkdir()
    for index in range(3):
        (source/f"f{index}.py").write_text("x = 1\n")
    private=tmp_path/"private"
    with pytest.raises(ValueError,match="bounded snapshot limits"):
        stage_source(str(source),private,max_files=2)
    assert list(private.iterdir())==[]


@pytest.mark.parametrize("relative,secret",[
    (".env",True),(".env.production",True),("keys/id_rsa",True),("certs/server.pem",True),("credentials/db.json",True),
    (".aws/config",True),("home/.ssh/known_hosts",True),("app/secrets.yaml",True),
    ("app.py",False),("config/settings.py",False),("docs/environment.md",False),("src/credential_helper.ts",False)])
def test_what_the_scanners_without_a_use_for_secrets_do_not_see(relative,secret):
    from vibe_audit.snapshot import secret_relative_path
    assert secret_relative_path(relative) is secret


def test_scanner_staging_root_is_private_and_copy_is_discarded(tmp_path):
    source=tmp_path/"source"
    (source/"pkg").mkdir(parents=True)
    (source/"pkg"/"app.py").write_text("value = input()\n")
    (source/".env").write_text("SYNTHETIC_SECRET=sentinel-local-fixture\n")
    private=tmp_path/"private"
    private.mkdir(mode=0o755)
    record=stage_source(str(source),private)
    if os.name=="posix":
        assert private.stat().st_mode & 0o777==0o700
    with pytest.raises(ValueError,match="outside private scanner staging"):
        discard_staging({"path":str(source)},private)
    assert (source/".env").exists()
    # Staged files are read-only; removal still succeeds.
    assert discard_staging(record,private)
    assert not Path(record["path"]).exists() and private.exists()


async def test_staged_copy_is_discarded_once_whitebox_stage_completes(tmp_path):
    store=Store(tmp_path)
    try:
        engine=Engine(store)
        run=engine.create(RunInput(name="Staging lifetime"))
        source=tmp_path/"source"
        source.mkdir()
        (source/".env").write_text("SYNTHETIC_SECRET=sentinel-local-fixture\n")
        run["staging"]=stage_source(str(source),store.root/"scanner-inputs")
        store.save(run)
        engine.start(run["id"])
        await engine.tasks[run["id"]]
        result=store.get(run["id"])
        assert result["stage"]=="complete",result.get("error")
        assert result["staging"]["discarded"] is True
        assert not Path(run["staging"]["path"]).exists()
    finally:
        store.close()


def test_failed_staging_leaves_no_partial_copy_and_records_skipped_directories(tmp_path):
    source=tmp_path/"source"
    for name in ["app.py","build/deploy.py","dist/bundle.js","node_modules/pkg/index.js",".git/config"]:
        (source/name).parent.mkdir(parents=True,exist_ok=True)
        (source/name).write_text("AKIA-synthetic\n")
    if os.name=="posix":
        (source/"linked").symlink_to(source/"build",target_is_directory=True)
    private=tmp_path/"private"
    record=stage_source(str(source),private)
    # No scanner or model sees these directories, so the record names each of them: the build output that holds source
    # apart, as a gap, from what is skipped by design.
    assert {"node_modules/",".git/"}<=set(record["omitted"])
    assert sorted(record["skipped_source"])==["build/","dist/"]
    assert os.name!="posix" or "linked/" in record["omitted"]
    assert [f["path"] for f in record["files"]]==["app.py"]
    discard_staging(record,private)
    with pytest.raises(ValueError,match="bounded snapshot limits"):
        stage_source(str(source),private,max_bytes=4)
    assert list(private.iterdir())==[]


async def test_staged_copy_never_outlives_a_failed_attempt_or_a_restart(tmp_path,monkeypatch):
    store=Store(tmp_path)
    try:
        engine=Engine(store)
        source=tmp_path/"source"
        source.mkdir()
        (source/".env").write_text("SYNTHETIC_SECRET=sentinel-local-fixture\n")
        # A blocked attempt drops its copy as well, not only a whitebox stage that completed.
        run=engine.create(RunInput(name="Blocked with a staged copy"))
        run["staging"]=stage_source(str(source),store.root/"scanner-inputs")
        store.save(run)
        async def blocked(run):
            raise PolicyError("Required model capability probe failed")
        monkeypatch.setattr(engine,"_preflight",blocked)
        engine.start(run["id"])
        await engine.tasks[run["id"]]
        result=store.get(run["id"])
        assert result["status"]=="blocked" and result["staging"]["discarded"] is True
        assert not Path(run["staging"]["path"]).exists()
        # At startup no attempt runs, so every copy still on disk, recorded or stray, is removed.
        orphan=engine.create(RunInput(name="Controller died while staged"))
        orphan["staging"]=stage_source(str(source),store.root/"scanner-inputs")
        store.save(orphan)
        stray=stage_source(str(source),store.root/"scanner-inputs")
        Engine(store)
        assert store.get(orphan["id"])["staging"]["discarded"] is True
        assert not Path(orphan["staging"]["path"]).exists() and not Path(stray["path"]).exists()
    finally:
        store.close()


async def test_resumed_scan_restages_only_an_unchanged_source(tmp_path,monkeypatch):
    store=Store(tmp_path)
    try:
        engine=Engine(store)
        source=tmp_path/"source"
        source.mkdir()
        (source/"app.py").write_text("value = input()\n")
        run=engine.create(RunInput(name="Resume after the copy was dropped"))
        run.update(mode="live",staging=stage_source(str(source),store.root/"scanner-inputs"),tool_results=[],tool_manifest={"tools":1},runtime_config_hash="h")
        run["manifest"].update(source_path=str(source),static_tools=["semgrep"])
        engine.discard_staging_copy(run)
        engine.runtime_configs["h"]={}
        engine.cancel_flags[run["id"]]=asyncio.Event()
        monkeypatch.setattr("vibe_audit.resource_manifest.resource_manifest",lambda config,tools:{"tools":1})
        scanned=[]
        class Runtime:
            async def run_scanner(self,tool,path,**kwargs):
                scanned.append(Path(path).joinpath("app.py").read_text())
                return {"status":"completed","findings":[],"gaps":[],"limitations":[]}
        monkeypatch.setattr(engine,"runtime",lambda run:Runtime())
        await engine._scan_source(run)
        assert scanned==["value = input()\n"] and run["staging"].get("discarded") is None
        engine.discard_staging_copy(run)
        run["tool_results"]=[]
        (source/"app.py").write_text("value = 'changed'\n")
        with pytest.raises(PolicyError,match="Source changed"):
            await engine._scan_source(run)
    finally:
        store.close()


async def test_trace_graph_and_requirement_gate(tmp_path):
    store=Store(tmp_path)
    engine,run=await demo(store)
    trace=store.trace(run["id"])
    kinds={entity["kind"] for entity in trace["entities"]}
    assert {"run","asset","dataflow","threat","requirement","case","execution","evidence","finding"}<=kinds
    assert {"violates","verified_by","executed_as","observed_in","supports"}<={link["relation"] for link in trace["links"]}
    bad=copy.deepcopy(run)
    bad["threat_model"]["requirements"][0]["threat_ids"]=[]
    bad["threat_model"]["hash"]=sealed(bad["threat_model"])
    with pytest.raises(PolicyError,match="traceability"):
        engine.policy.threat_gate(bad)
    store.close()


@pytest.mark.parametrize("backend",["sqlite","postgres"])
async def test_graph_and_job_commit_rollback_is_atomic(tmp_path,monkeypatch,backend):
    url=os.getenv("VIBEAUDIT_TEST_DATABASE_URL") if backend=="postgres" else None
    if backend=="postgres" and not url:
        pytest.skip("Provide dedicated PostgreSQL integration database")
    store=Store(tmp_path,url)
    _,run=await demo(store)
    job=store.job(run["id"],run["cases"][0])
    store.update_job(job,"sent",{"side_effects":True})
    original=store.get(run["id"])
    execute=store._execute
    def fail(sql,args=()):
        if sql.startswith("INSERT INTO entity_versions"):
            raise RuntimeError("Injected graph persistence failure")
        return execute(sql,args)
    monkeypatch.setattr(store,"_execute",fail)
    run["name"]="must rollback"
    # The finished execution is a new entity of the run, so its graph rows are written with it.
    execution={"id":job,"case_id":run["cases"][0]["id"],"status":"pass"}
    run["executions"].append(execution)
    with pytest.raises(RuntimeError,match="Injected"):
        store.finish_job(job,execution,run)
    assert store.get(run["id"])["name"]==original["name"]
    assert store.get(run["id"])["executions"]==original["executions"]
    assert next(j for j in store.jobs(run["id"]) if j["id"]==job)["status"]=="sent"
    monkeypatch.setattr(store,"_execute",execute)
    restarted=Engine(store,url)
    with pytest.raises(PolicyError,match="outcome_unknown"):
        restarted.start(run["id"],resume=True)
    store.close()


def test_postgres_store_connects_with_a_timeout_and_survives_a_dropped_connection(tmp_path,monkeypatch):
    import psycopg
    url=os.getenv("VIBEAUDIT_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Provide dedicated PostgreSQL integration database")
    connect=psycopg.connect
    kwargs=[]
    def recording(*args,**options):
        kwargs.append(options)
        return connect(*args,**options)
    monkeypatch.setattr(psycopg,"connect",recording)
    store=Store(tmp_path,url)
    assert kwargs[-1]["connect_timeout"]==5 and kwargs[-1]["autocommit"] is True
    # The shared test database keeps earlier runs' rows: a fixed id would be a second insert of a stored run.
    run=new_run("run-dropped-"+uuid.uuid4().hex,RunInput(name="dropped connection"))
    store.save(run)
    # A database restart drops the connection: the next statement outside a transaction reconnects once.
    store.conn.close()
    assert store.get(run["id"])["name"]=="dropped connection"
    assert len(kwargs)==2
    # Inside a transaction the lost work is the caller's: the error propagates and nothing is retried.
    with pytest.raises(psycopg.OperationalError):
        with store.transaction():
            store.conn.close()
            store._execute("SELECT 1")
    assert store.get(run["id"])["name"]=="dropped connection"
    store.close()


def test_the_transaction_after_one_a_dropped_connection_ended_is_still_atomic(tmp_path):
    import psycopg
    url=os.getenv("VIBEAUDIT_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Provide dedicated PostgreSQL integration database")
    store=Store(tmp_path,url)
    try:
        run=new_run("run-redropped-"+uuid.uuid4().hex,RunInput(name="dropped mid-transaction"))
        store.save(run)
        job=store.job(run["id"],{"id":"case-1","hash":"h"})
        store.update_job(job,"sent",{"side_effects":True})
        stale=store.get(run["id"])
        store.save(store.get(run["id"]))
        # A database restart ends the session while a transaction is open: that transaction fails as before.
        with pytest.raises(psycopg.OperationalError):
            with store.transaction():
                with psycopg.connect(url,autocommit=True) as admin:
                    admin.execute("SELECT pg_terminate_backend(%s, 5000)",(store.conn.info.backend_pid,))
                store._execute("SELECT 1")
        # The next transaction, with no statement between, must still be all or nothing: a stale copy's save fails,
        # so the job may not be finished without the execution it belongs to, or resume would send its request again.
        execution={"id":job,"case_id":"case-1","status":"pass"}
        stale["executions"].append(execution)
        with pytest.raises(RunConflict):
            store.finish_job(job,execution,stale)
        assert next(j for j in store.jobs(run["id"]) if j["id"]==job)["status"]=="sent"
    finally:
        store.close()


def test_workspace_settings_catalog_and_linked_retest(tmp_path):
    app=create_app(tmp_path,testing=True)
    with TestClient(app) as client:
        csrf=client.get("/api/session",headers={"X-VibeAudit-Token":app.state.session_token}).json()["csrf_token"]
        client.headers["X-CSRF-Token"]=csrf
        headers={"x-csrf-token":csrf}
        profile={"id":"commander","role":"commander","provider":"openai","model_id":"operator-selects-model","family":"openai","endpoint":"https://api.openai.com/v1","credential_env":"VIBEAUDIT_OPENAI_KEY"}
        assert client.put("/api/models/commander",json=profile,headers=headers).status_code==200
        assert client.get("/api/models").json()["models"][0]["credential_env"]=="VIBEAUDIT_OPENAI_KEY"
        assert client.put("/api/projects/p1",json={"id":"p1","name":"Saved setup","configuration":{"mode":"demo"}},headers=headers).status_code==200
        assert client.get("/api/projects").json()["projects"][0]["id"]=="p1"
        catalogs=client.get("/api/catalogs")
        assert catalogs.status_code==200
        assert len(catalogs.json()["entries"])>400
        # Run the async engine on TestClient's loop, preserving the real API store.
        engine,run=client.portal.call(demo,app.state.store)
        trace=client.get(f"/api/runs/{run['id']}/trace")
        assert trace.status_code==200 and trace.json()["links"]
        body={"name":"Fixed deployment","source_path":"","deployment_id":"fixed-v2","finding_ids":[run["findings"][0]["id"]]}
        response=client.post(f"/api/runs/{run['id']}/retest",json=body,headers=headers)
        assert response.status_code==201,response.text
        child=response.json()
        assert child["manifest"]["parent_run_id"]==run["id"]
        assert child["status"]=="created" and child["executions"]==[]
        assert len(child["manifest"]["cases"])==3
        finding_id=run["findings"][0]["id"]
        links=client.get(f"/api/runs/{child['id']}/trace").json()["links"]
        assert {(l["target_kind"],l["target_id"]) for l in links if l["relation"]=="retests"}=={("run",run["id"]),("finding",finding_id)}
        markdown=client.get(f"/api/runs/{child['id']}/report",params={"format":"markdown"}).text
        assert "Retest of: "+run["id"]+" (findings: "+finding_id.replace("_","\\_")+")" in markdown
        sarif=client.get(f"/api/runs/{child['id']}/report",params={"format":"sarif"}).json()["runs"][0]["properties"]
        assert sarif=={
            "runId":child["id"],"retestOf":run["id"],"retestedFindingIds":[finding_id],
            "mode":"demo","synthetic":True,"stage":"intake","status":"created",
            "coverageGaps":[],"capabilityLimits":[],"caseOutcomes":[],
            "report_summary":{"workflow":"pending","coverage":"unverified","gap_count":0,
                              "unresolved_count":0,"evidence_integrity":"absent"},
        }
        assert "retestOf" not in client.get(f"/api/runs/{run['id']}/report",params={"format":"sarif"}).json()["runs"][0]["properties"]
        assert "Retest of" not in client.get(f"/api/runs/{run['id']}/report",params={"format":"markdown"}).text
        chinese=client.get(f"/api/runs/{child['id']}/report",params={"format":"markdown","lang":"zh-Hant"}).text
        assert "複測對象："+run["id"]+"（發現："+finding_id.replace("_","\\_")+"）" in chinese and "## 發現" in chinese
        assert client.get(f"/api/runs/{child['id']}/report",params={"format":"markdown","lang":"fr"}).status_code==400
        # A parent whose model-designed case carries a header its scope never listed cannot be retested as is:
        # the refusal comes at creation, names the case and says what to do, instead of failing after the white-box stage.
        parent=app.state.store.get(run["id"])
        parent["cases"][0].update(designed_by="model",headers={"Accept":"application/json"})
        app.state.store.save(parent)
        refused=client.post(f"/api/runs/{run['id']}/retest",json=body,headers=headers)
        assert refused.status_code==409 and parent["cases"][0]["id"] in refused.json()["detail"]
        assert "new assessment" in refused.json()["detail"] and "model_headers" in refused.json()["detail"]
        # Without the unlisted header the same model-designed case is retested as before.
        parent["cases"][0]["headers"]={}
        app.state.store.save(parent)
        assert client.post(f"/api/runs/{run['id']}/retest",json=body,headers=headers).status_code==201
        # The preflight applies every request rule the case gate would, not only the header vocabulary: a model case
        # with an identity the operator never marked model-selectable is refused at creation too.
        parent["cases"][0]["identity"]="tenant-a-admin"
        app.state.store.save(parent)
        refused=client.post(f"/api/runs/{run['id']}/retest",json=body,headers=headers)
        assert refused.status_code==409 and parent["cases"][0]["id"] in refused.json()["detail"]
        assert "new assessment" in refused.json()["detail"]


def test_run_inventory_carries_summaries_and_concurrent_decisions_both_persist(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    app=create_app(tmp_path,testing=True)
    with TestClient(app) as client:
        csrf=client.get("/api/session",headers={"X-VibeAudit-Token":app.state.session_token}).json()["csrf_token"]
        client.headers["X-CSRF-Token"]=csrf
        _,run=client.portal.call(demo,app.state.store)
        listed=client.get("/api/runs").json()["runs"]
        assert [entry["id"] for entry in listed]==[run["id"]]
        # The inventory names and sizes a run; its events, findings and evidence come with the run itself.
        from vibe_audit.store import SUMMARY_FIELDS
        assert {"id","name","mode","status","stage","created_at","updated_at","usage"}<=set(listed[0])<=set(SUMMARY_FIELDS)
        assert listed[0]["name"]==run["name"] and listed[0]["status"]==run["status"] and listed[0]["usage"]==run["usage"]
        whole=client.get(f"/api/runs/{run['id']}").json()
        assert {"events","findings","artifacts"}<=set(whole) and all(whole.get(key)==value for key,value in listed[0].items())
        execution={x["case_id"]:x["evidence_id"] for x in run["executions"]}
        hypotheses=[f for f in run["findings"] if f["state"]=="hypothesis"][:2]
        assert len(hypotheses)==2
        def decide(finding):
            body={"decision":"inconclusive","rationale":"Operator retest","evidence_ids":[execution["C-003"]],"threat_ids":["T-002"]}
            return client.post(f"/api/runs/{run['id']}/findings/{finding['id']}/decision",json=body).status_code
        # Two decisions at once read, change and save the same run; each must keep the other's change.
        with ThreadPoolExecutor(2) as pool:
            assert list(pool.map(decide,hypotheses))==[200,200]
        stored=app.state.store.get(run["id"])
        assert [f["state"] for f in stored["findings"] if f["id"] in {h["id"] for h in hypotheses}]==["inconclusive","inconclusive"]
        assert sum("recorded an evidence-linked decision" in e["message"] for e in stored["events"])==2


def test_finding_decision_needs_independent_execution_evidence(tmp_path):
    app=create_app(tmp_path,testing=True)
    with TestClient(app) as client:
        csrf=client.get("/api/session",headers={"X-VibeAudit-Token":app.state.session_token}).json()["csrf_token"]
        client.headers["X-CSRF-Token"]=csrf
        headers={"x-csrf-token":csrf}
        _,run=client.portal.call(demo,app.state.store)
        observed=next(f for f in run["findings"] if f["agent_ids"]==["blackbox-worker"])
        execution={x["case_id"]:x["evidence_id"] for x in run["executions"]}
        producers={a["id"]:a["producer"] for a in run["artifacts"]}
        snapshot=next(key for key,producer in producers.items() if producer=="source-snapshot")
        reviews=[key for key,producer in producers.items() if producer.startswith("reviewer-")]
        # A hypothesis some review did not raise, so that review is not its own evidence.
        hypothesis=next(f for f in run["findings"] if f["state"]=="hypothesis" and set(reviews)-set(f["evidence_ids"]))
        review=next(key for key in reviews if key not in hypothesis["evidence_ids"])
        def decide(finding,decision,*evidence,threats=()):
            url=f"/api/runs/{run['id']}/findings/{finding['id']}/decision"
            body={"decision":decision,"rationale":"Operator retest","evidence_ids":list(evidence),"threat_ids":list(threats)}
            return client.post(url,json=body,headers=headers)
        # An observed violation is cleared by a linked retest, never by another pass in the same run.
        for decision in ["refuted","inconclusive"]:
            response=decide(observed,decision,execution["C-002"])
            assert response.status_code==409 and "retest" in response.json()["detail"],response.text
        for decision,evidence,threats,reason in [
                ("refuted",[snapshot],["T-001"],"black-box execution"),
                ("inconclusive",[review],["T-001"],"black-box execution"),
                ("refuted",[execution["C-002"],snapshot],["T-001"],"black-box execution"),
                ("refuted",[execution["C-002"]],[],"Name the threats"),
                ("refuted",[execution["C-002"]],["T-404"],"Name the threats"),
                # C-003 tests T-002, so it says nothing about T-001.
                ("inconclusive",[execution["C-003"]],["T-001"],"tests the finding's threats"),
                ("refuted",[execution["C-003"]],["T-002"],"security property held"),
                # C-002 passed, but C-001 observed a T-001 violation in the same run.
                ("refuted",[execution["C-002"]],["T-001"],"observed a violation"),
                ("refuted",[str(uuid.uuid4())],["T-001"],"belong to this run")]:
            response=decide(hypothesis,decision,*evidence,threats=threats)
            assert response.status_code==409 and reason in response.json()["detail"],response.text
        assert app.state.store.get(run["id"])["findings"]==run["findings"]
        response=decide(hypothesis,"inconclusive",execution["C-003"],threats=["T-002"])
        assert response.status_code==200,response.text
        # A run whose only T-001 execution passed lets that pass refute the hypothesis.
        stored=app.state.store.get(run["id"])
        stored["executions"]=[e for e in stored["executions"] if e["case_id"]!="C-001"]
        stored["findings"]=[f for f in stored["findings"] if f["id"]!=observed["id"]]
        app.state.store.save(stored)
        response=decide(hypothesis,"refuted",execution["C-002"],threats=["T-001"])
        assert response.status_code==200,response.text
        decided=next(f for f in response.json()["findings"] if f["id"]==hypothesis["id"])
        assert decided["state"]=="refuted"
        assert [d["previous_state"] for d in decided["decisions"]]==["hypothesis","inconclusive"]
        assert [d["threat_ids"] for d in decided["decisions"]]==[["T-002"],["T-001"]]
        # A tampered evidence file is an integrity failure (409), the same answer the evidence routes give, not a 500.
        record=next(a for a in run["artifacts"] if a["id"]==execution["C-003"])
        path=app.state.store.artifacts/record["filename"]
        tampered=path.read_text(encoding="utf-8").replace('"producer": "blackbox-worker"','"producer": "tampered"',1)
        assert tampered!=path.read_text(encoding="utf-8")
        path.write_text(tampered,encoding="utf-8")
        response=decide(hypothesis,"inconclusive",execution["C-003"],threats=["T-002"])
        assert response.status_code==409 and response.json()["detail"]=="Evidence integrity check failed",response.text


async def test_postgres_resume_from_stored_records_does_not_duplicate_executions(tmp_path):
    url=os.getenv("VIBEAUDIT_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Provide dedicated PostgreSQL integration database")
    store=Store(tmp_path,url)
    engine=Engine(store,url)
    run=engine.create(RunInput(name="PostgreSQL resume integration"))
    engine.start(run["id"])
    await engine.tasks[run["id"]]
    original=store.get(run["id"])
    assert original["stage"]=="complete",original.get("error")
    assert len(original["executions"])==3
    # A fresh controller resumes from the stored run records (completed_stages), not from a graph checkpoint.
    restarted=Engine(store,url)
    restarted.start(run["id"],resume=True)
    await restarted.tasks[run["id"]]
    resumed=store.get(run["id"])
    assert [e["id"] for e in resumed["executions"]]==[e["id"] for e in original["executions"]]
    assert resumed["usage"]==original["usage"]
    store.close()


# MULE_INTERNAL has no Python codec: psycopg raises NotSupportedError when asked for the connection's Python encoding.
@pytest.mark.parametrize("server,client",[("SQL_ASCII","SQL_ASCII"),("UTF8","SQL_ASCII"),("SQL_ASCII","UTF8"),("UTF8","MULE_INTERNAL")])
def test_store_refuses_a_non_utf8_postgres_database(tmp_path,monkeypatch,server,client):
    import psycopg
    closed=[]
    class Info:
        @property
        def encoding(self):
            if client=="MULE_INTERNAL":raise psycopg.NotSupportedError("codec not available in Python: 'MULE_INTERNAL'")
            return {"UTF8":"utf-8","SQL_ASCII":"ascii"}[client]
        @staticmethod
        def parameter_status(name):return {"server_encoding":server,"client_encoding":client}.get(name)
    class Conn:
        info=Info()
        def close(self):closed.append(True)
        def execute(self,*_):raise AssertionError("No statement may run on a non-UTF8 database")
    monkeypatch.setattr(psycopg,"connect",lambda *a,**k:Conn())
    with pytest.raises(ValueError,match="UTF8"):
        Store(tmp_path/"data","postgresql://synthetic/db")
    assert closed==[True]


def test_limitations_come_in_chinese_and_english_in_the_same_order():
    # The console shows limitations_zh in its Chinese interface and limitations in English, matched by position.
    from vibe_audit.api import LIMITATIONS, LIMITATIONS_ZH
    assert len(LIMITATIONS)==len(LIMITATIONS_ZH)
    assert all(text.isascii() for text in LIMITATIONS)
    assert all(any("一"<=c<="鿿" for c in text) for text in LIMITATIONS_ZH)


@pytest.mark.parametrize("backend",["sqlite","postgres"])
def test_events_are_appended_once_and_never_rewritten_with_the_run(tmp_path,backend):
    """Each save writes the run's body and only the events not yet stored; reads put them back in sequence."""
    url=os.getenv("VIBEAUDIT_TEST_DATABASE_URL") if backend=="postgres" else None
    if backend=="postgres" and not url:
        pytest.skip("Provide dedicated PostgreSQL integration database")
    store=Store(tmp_path,url)
    try:
        run_id="run-"+uuid.uuid4().hex
        event=lambda seq:{"seq":seq,"at":f"2026-10-09T00:00:0{seq}Z","stage":"intake","message":f"Event {seq}","level":"info","agent_id":None}
        run={"id":run_id,"name":"events","mode":"demo","status":"running","stage":"intake","created_at":"2026-10-09T00:00:00Z","updated_at":"",
             "manifest":{"name":"events","mode":"demo","parent_run_id":None},"events":[event(1),event(2),event(3)],"usage":{"requests":0},"error":None}
        store.save(run)
        count=lambda:store._execute(placeholders("SELECT count(*) FROM events WHERE run_id=?",store.postgres),(run_id,)).fetchone()[0]
        body=lambda:json.loads(store._execute(placeholders("SELECT payload FROM runs WHERE id=?",store.postgres),(run_id,)).fetchone()[0])
        assert count()==3 and "events" not in body()
        # A later save with two more events inserts those two; the stored three are not written again.
        run["events"]+=[event(4),event(5)]
        writes=[]
        execute=store._execute
        store._execute=lambda sql,args=():(writes.append(sql) if sql==store.sql["insert_event"] else None) or execute(sql,args)
        store.save(run)
        assert len(writes)==2 and count()==5
        assert [e["seq"] for e in store.get(run_id)["events"]]==[1,2,3,4,5]
        assert [e["seq"] for e in store.events_after(run_id,3)]==[4,5] and store.events_after(run_id,5)==[]
        assert store.summary(run_id)["status"]=="running" and "events" not in store.summary(run_id)
        assert all("events" not in entry for entry in store.summaries())
        assert [e["seq"] for e in next(r for r in store.list() if r["id"]==run_id)["events"]]==[1,2,3,4,5]
        with pytest.raises(RunNotFound):
            store.events_after("missing",0)
        # A row written before events had their own table carries them in its body: read as they are, moved on the next save.
        legacy_id="run-"+uuid.uuid4().hex
        legacy={**run,"id":legacy_id,"events":[event(1),event(2)]}
        execute(placeholders("INSERT INTO runs (id,payload,updated) VALUES (?,?,?)",store.postgres),(legacy_id,json.dumps(legacy),"2026-10-09T00:00:00Z"))
        assert [e["seq"] for e in store.get(legacy_id)["events"]]==[1,2] and store.events_after(legacy_id,0)==[]
        stored=store.get(legacy_id)
        stored["events"].append(event(3))
        store.save(stored)
        assert [e["seq"] for e in store.get(legacy_id)["events"]]==[1,2,3] and [e["seq"] for e in store.events_after(legacy_id,0)]==[1,2,3]
        assert "events" not in json.loads(execute(store.sql["run"],(legacy_id,)).fetchone()[0])
    finally:
        store.close()


@pytest.mark.parametrize("backend",["sqlite","postgres"])
def test_a_save_writes_only_the_graph_rows_not_stored_yet(tmp_path,monkeypatch,backend):
    url=os.getenv("VIBEAUDIT_TEST_DATABASE_URL") if backend=="postgres" else None
    if backend=="postgres" and not url:
        pytest.skip("Provide dedicated PostgreSQL integration database")
    store=Store(tmp_path,url)
    try:
        cases=[{"id":f"C-{n}","title":f"case {n}","requirement_id":"R-1","threat_ids":["T-1"]} for n in (1,2)]
        run={"id":"run-"+uuid.uuid4().hex,"name":"graph","mode":"demo","status":"running","stage":"intake","created_at":"2026-11-27T00:00:00Z",
             "updated_at":"","manifest":{"name":"graph","mode":"demo","parent_run_id":None},"events":[],"cases":cases,"executions":[],
             "usage":{"requests":0},"error":None}
        store.save(run)
        writes=[]
        execute=store._execute
        graph={store.sql["insert_entity"]:"entity",store.sql["insert_relation"]:"relation"}
        def counting(sql,args=()):
            if sql in graph:
                writes.append(graph[sql])
            return execute(sql,args)
        monkeypatch.setattr(store,"_execute",counting)
        # Nothing of the graph changed: no row is sent again.
        store.save(run)
        assert writes==[]
        # One case changed: its new version is the one row written; its links are the same links.
        cases[1]["title"]="changed"
        store.save(run)
        assert writes==["entity"]
        # A save that rolls back forgets what it wrote, so the next one writes it again.
        cases[0]["title"]="rolled back"
        writes.clear()
        def failing_commit(sql,args=()):
            if sql=="COMMIT":
                raise RuntimeError("synthetic commit failure")
            return counting(sql,args)
        monkeypatch.setattr(store,"_execute",failing_commit)
        with pytest.raises(RuntimeError):
            store.save(run)
        monkeypatch.setattr(store,"_execute",counting)
        store.save(run)
        assert writes==["entity","entity"]
        versions=[e for e in store.trace(run["id"])["entities"] if e["kind"]=="case"]
        assert sorted((e["id"],e["current"]) for e in versions)==[("C-1",False),("C-1",True),("C-2",False),("C-2",True)]
        # A store opened later reads what is stored and sends none of it again.
        writes.clear()
        reopened=Store(tmp_path,url)
        try:
            again=reopened.get(run["id"])
            monkeypatch.setattr(reopened,"_execute",lambda sql,args=(),execute=reopened._execute:(writes.append(sql) if sql in graph else None) or execute(sql,args))
            reopened.save(again)
            assert writes==[]
        finally:
            reopened.close()
    finally:
        store.close()


def test_store_sql_table_holds_only_bound_placeholders_and_differs_by_dialect_alone(tmp_path):
    """Every statement is a constant: values are bound, never spliced, so a ? is always a placeholder and % never appears."""
    import re
    from vibe_audit import store as store_module
    for name, text in store_module.SQL.items():
        assert "%" not in text, name
        assert "?" not in "".join(re.findall(r"'[^']*'", text)), f"{name}: a ? inside quotes would be rewritten on PostgreSQL"
    for_sqlite, for_postgres = store_module.dialect(store_module.SQL, False), store_module.dialect(store_module.SQL, True)
    assert for_sqlite == store_module.SQL and for_sqlite is not store_module.SQL
    assert set(for_postgres) == set(store_module.SQL)
    assert all("?" not in text and text.count("%s") == store_module.SQL[name].count("?") for name, text in for_postgres.items())
    sqlite_store = Store(tmp_path / "data")
    assert sqlite_store.sql == store_module.SQL and not sqlite_store.postgres
    sqlite_store.close()


def test_probe_rejects_non_string_model_origins_and_https_session_sets_secure_cookie(tmp_path):
    from fastapi.testclient import TestClient
    from vibe_audit.api import create_app
    from vibe_audit.settings import Settings

    app = create_app(data_dir=tmp_path / "http", testing=True)
    with TestClient(app) as client:
        token = app.state.session_token
        session = client.get("/api/session", headers={"X-VibeAudit-Token": token})
        assert session.status_code == 200
        csrf = session.json()["csrf_token"]
        bad = client.post(
            "/api/models/probe",
            headers={"X-CSRF-Token": csrf},
            json={
                "profile": {"id": "m1", "role": "commander", "provider": "openai_compatible", "model_id": "x", "family": "x", "endpoint": "http://127.0.0.1:11434/v1"},
                "budget": {"max_seconds": 30, "max_requests": 1, "max_model_calls": 1, "max_tokens": 1000},
                "data_policy": "cloud_allowed",
                "allowed_model_origins": [123],
            },
        )
        assert bad.status_code == 422
        assert bad.json()["detail"] == "allowed_model_origins must list origin strings"

    https_settings = Settings.from_environ({"VIBEAUDIT_UI_ORIGINS": "https://console.local:8443"}, data_dir=tmp_path / "https")
    https_app = create_app(settings=https_settings, testing=False)
    with TestClient(https_app, base_url="https://console.local:8443") as client:
        session = client.get("/api/session", headers={"X-VibeAudit-Token": https_app.state.session_token, "Host": "console.local:8443"})
        assert session.status_code == 200
        assert "secure" in session.headers.get("set-cookie", "").lower()


@pytest.mark.skipif(os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="Needs POSIX permissions that apply to this user")
def test_unreadable_entries_are_recorded_as_omitted_not_silently_dropped(tmp_path):
    source = tmp_path / "repo"
    (source / "locked").mkdir(parents=True)
    (source / "locked" / "secret.py").write_text("x = 1\n")
    (source / "ok.py").write_text("y = 2\n")
    (source / "nope.py").write_text("z = 3\n")
    os.chmod(source / "locked", 0)
    os.chmod(source / "nope.py", 0)
    try:
        staged = stage_source(str(source), tmp_path / "private")
        assert "locked/" in staged["omitted"] and "nope.py" in staged["omitted"]
        assert [f["path"] for f in staged["files"]] == ["ok.py"]
        discard_staging(staged, tmp_path / "private")
    finally:
        os.chmod(source / "locked", 0o755)
        os.chmod(source / "nope.py", 0o644)


def test_a_retest_takes_only_the_cases_testing_the_selected_findings(tmp_path):
    app = create_app(tmp_path, testing=True)
    with TestClient(app) as client:
        client.headers["X-CSRF-Token"] = client.get("/api/session", headers={"X-VibeAudit-Token": app.state.session_token}).json()["csrf_token"]
        _, run = client.portal.call(demo, app.state.store)
        observed = next(f for f in run["findings"] if f["state"] == "validated_dynamic")
        body = {"name": "Fix check", "source_path": "", "deployment_id": "fixed-v2", "finding_ids": [observed["id"]]}
        child = client.post(f"/api/runs/{run['id']}/retest", json=body)
        assert child.status_code == 201, child.text
        cases = child.json()["manifest"]["cases"]
        assert cases and all(set(c["threat_ids"]) & set(observed["threat_ids"]) for c in cases)
        assert len(cases) < len(run["cases"])
