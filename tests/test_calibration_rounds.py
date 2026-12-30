"""Calibration rounds through the console API: the benchmark run from the workbench, behind the operator's session.

Every test runs on SQLite and, when VIBEAUDIT_TEST_DATABASE_URL names a PostgreSQL server, on a database of its own
there, since a test reads every round the store holds; without it the PostgreSQL cases skip."""
import os
import time
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest
from fastapi.testclient import TestClient

from vibe_audit.api import create_app


@pytest.fixture(autouse=True)
def private_store(monkeypatch):
    # create_app falls back to this variable, and integration runs point it at the shared test database.
    monkeypatch.delenv("VIBEAUDIT_DATABASE_URL", raising=False)


@pytest.fixture(params=["sqlite", "postgres"])
def database_url(request):
    """None for SQLite in the data directory; for PostgreSQL, the URL of a database created for this test alone."""
    if request.param == "sqlite":
        yield None
        return
    service = os.getenv("VIBEAUDIT_TEST_DATABASE_URL")
    if not service:
        pytest.skip("Provide dedicated PostgreSQL integration database")
    import psycopg
    name = "calibration_test_" + uuid.uuid4().hex
    with psycopg.connect(service, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}" TEMPLATE template0 ENCODING \'UTF8\'')
    yield urlunsplit(urlsplit(service)._replace(path="/" + name))
    with psycopg.connect(service, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


@pytest.fixture
def new_app(tmp_path, database_url):
    """A console on this test's data directory and database; called again, the console that restarts on them."""
    def console():
        app = create_app(tmp_path, database_url, testing=True)
        # The case runs on the backend it is named for, never on SQLite in its place.
        assert app.state.store.postgres is (database_url is not None)
        return app
    return console


@pytest.fixture
def client(new_app):
    app = new_app()
    with TestClient(app) as client:
        csrf = client.get("/api/session", headers={"X-VibeAudit-Token": app.state.session_token}).json()["csrf_token"]
        client.headers["X-CSRF-Token"] = csrf
        yield client


def test_the_datasets_a_round_can_use_are_the_bundled_ones_that_load(client):
    # benchmarks/ holds one dataset; benchmarks/examples/ is the blind-review matching walkthrough, not a round's input.
    response = client.get("/api/calibration-rounds/datasets")
    assert response.status_code == 200
    assert response.json() == {"datasets": [{"file": "synthetic-v1.json", "id": "synthetic-workflow-v1", "synthetic": True,
                                             "samples": {"train": 1, "validation": 1, "test": 2}}]}


SYNTHETIC = {"dataset": "synthetic-v1.json", "mode": "synthetic", "split": "test", "seed": 731, "repetitions": 1}


def test_a_created_round_waits_to_be_started_and_states_its_worst_case(client):
    # The test split holds 2 samples and there are 7 arms, so one repetition schedules 14 jobs; the default budget
    # allocates each 12000 tokens.
    response = client.post("/api/calibration-rounds", json=SYNTHETIC)
    assert response.status_code == 201, response.text
    created = response.json()
    assert created["status"] == "created" and created["jobs"] == 14 and created["worst_case_tokens"] == 168000
    assert client.get(f"/api/calibration-rounds/{created['id']}").json()["status"] == "created"
    assert [r["id"] for r in client.get("/api/calibration-rounds").json()["rounds"]] == [created["id"]]


def finished(client, round_id, timeout=20):
    """The round once it has stopped running, read back through the API."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = client.get(f"/api/calibration-rounds/{round_id}").json()
        if current["status"] not in {"created", "starting", "running"}:
            return current
        time.sleep(0.05)
    raise AssertionError(f"round {round_id} still {current['status']} after {timeout}s")


def test_a_started_round_runs_in_the_background_and_keeps_every_job(client):
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    response = client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 168000})
    assert response.status_code == 202, response.text
    done = finished(client, created["id"])
    assert done["status"] == "completed"
    assert len(done["records"]) == 14 and done["report"]["status"] == "completed"
    # Every synthetic model step is charged 600, so a sample's seven arms charge 600 + 600 + 600 (the singles),
    # 1800 (same_model_repeat), 1800 (heterogeneous), 2400 (debate) and 0 (traditional): 7800, and two samples 15600.
    assert done["usage"]["tokens"] == 15600


def test_a_round_whose_run_breaks_ends_failed_with_a_fixed_reason(client, tmp_path, monkeypatch):
    import shutil
    from vibe_audit import calibration_api
    datasets = tmp_path / "datasets"
    datasets.mkdir()
    shutil.copy(calibration_api.DATASETS / "synthetic-v1.json", datasets / "synthetic-v1.json")
    monkeypatch.setattr(calibration_api, "DATASETS", datasets)
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    # The dataset breaks between creation and start, so the round's own run raises in the background.
    (datasets / "synthetic-v1.json").write_text("{", encoding="utf-8")
    assert client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 168000}).status_code == 202
    done = finished(client, created["id"])
    assert done["status"] == "failed"
    assert done["error"] == "Calibration round stopped by an unexpected error; the local diagnostics log has where"
    assert done["error_zh"] == "校準輪次因未預期的錯誤而停止；發生的位置記在本機的診斷 log"
    # It broke before any job ended and asked no probe, so it was charged nothing, and says so.
    assert done["usage"] == {"tokens": 0}


def saved_models(client, families=("family-a", "family-b", "family-c")):
    """Three model settings saved through the console, as the operator would, one per family given."""
    for alias, family in zip("abc", families):
        profile = {"id": f"reviewer-{alias}", "role": "reviewer", "provider": "openai_compatible", "model_id": f"test-{alias}",
                   "family": family, "endpoint": "http://127.0.0.1:9999/v1", "credential_env": "", "max_output_tokens": 1000}
        assert client.put(f"/api/models/reviewer-{alias}", json=profile).status_code == 200
    return {alias: f"reviewer-{alias}" for alias in "abc"}


def live_round(models):
    return {"dataset": "synthetic-v1.json", "mode": "live", "split": "test", "seed": 731, "repetitions": 1, "models": models,
            "data_policy": "local_only", "allowed_model_origins": ["http://127.0.0.1:9999"]}


def test_a_live_round_uses_three_saved_models_and_keeps_them_as_they_were(client):
    models = saved_models(client)
    response = client.post("/api/calibration-rounds", json=live_round(models))
    assert response.status_code == 201, response.text
    created = response.json()
    # A live job is allocated 120000 tokens, and the test split schedules 14 jobs.
    assert created["jobs"] == 14 and created["worst_case_tokens"] == 1680000
    assert {alias: p["model_id"] for alias, p in created["profiles"].items()} == {"a": "test-a", "b": "test-b", "c": "test-c"}
    # Editing a saved model later changes nothing the created round asks with.
    edited = {"id": "reviewer-a", "role": "reviewer", "provider": "openai_compatible", "model_id": "edited", "family": "family-a",
              "endpoint": "http://127.0.0.1:9999/v1", "credential_env": "", "max_output_tokens": 1000}
    client.put("/api/models/reviewer-a", json=edited)
    assert client.get(f"/api/calibration-rounds/{created['id']}").json()["profiles"]["a"]["model_id"] == "test-a"


def test_a_live_round_needs_three_model_families(client):
    # The heterogeneous and debate arms compare three families; two models of one family would compare less.
    models = saved_models(client, families=("family-a", "family-a", "family-c"))
    response = client.post("/api/calibration-rounds", json=live_round(models))
    assert response.status_code == 422
    assert response.json()["detail"] == "a, b and c must be three saved models of three different families"
    assert client.get("/api/calibration-rounds").json()["rounds"] == []


@pytest.mark.parametrize("models", [{"a": "reviewer-a", "b": "reviewer-b"}, {"a": "reviewer-a", "b": "reviewer-b", "c": "never-saved"}, None])
def test_a_live_round_names_a_saved_model_for_each_of_a_b_and_c(client, models):
    saved_models(client)
    response = client.post("/api/calibration-rounds", json=live_round(models))
    assert response.status_code == 422
    assert response.json()["detail"] == "a, b and c must be three saved models of three different families"


def test_a_live_round_states_its_data_policy(client):
    # Where the dataset's code may be sent is the operator's call each time; there is no default.
    body = live_round(saved_models(client))
    del body["data_policy"]
    response = client.post("/api/calibration-rounds", json=body)
    assert response.status_code == 422
    assert response.json()["detail"] == "A live round needs an explicit data policy"


def test_a_live_round_whose_model_fails_its_probe_does_not_start(client):
    from fakes import answer_with
    from vibe_audit.providers import ProviderError
    def answer(profile, messages, schema):
        if profile["model_id"] == "test-c":
            # Refused before anything left, so c is charged nothing.
            raise ProviderError("refused", code="provider_http_400", sent=False)
        return answer_with({"finding_ids": [], "rationale": "Fake port answer, not a real model result"}, tokens=11)
    from fakes import FakePort
    client.app.state.engine.model_port = FakePort(answer=answer)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    response = client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 1680000})
    assert response.status_code == 409
    assert {key: response.json()[key] for key in ("alias", "code")} == {"alias": "c", "code": "provider_http_400"}
    after = client.get(f"/api/calibration-rounds/{created['id']}").json()
    # a and b answered once each at 11 tokens; the probe's cost is the round's even though it never started.
    assert after["status"] == "created" and after["probe_tokens"] == 22 and after["usage"]["tokens"] == 22


def test_a_live_round_whose_probes_pass_runs_and_charges_its_probes_too(client):
    from fakes import FakePort, answer_with
    port = FakePort(answer=lambda profile, messages, schema: answer_with(
        {"finding_ids": ["ast:eval:app.py:2"], "rationale": "Fake port answer, not a real model result"}, tokens=11))
    client.app.state.engine.model_port = port
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    assert client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 1680000}).status_code == 202
    done = finished(client, created["id"])
    assert done["status"] == "completed" and len(done["records"]) == 14
    # Each sample asks 13 model steps (3 singles, 3 repeats, 3 heterogeneous, 4 debate) and the AST arm charges nothing:
    # 2 samples x 13 steps x 11 tokens = 286, and the three probes 3 x 11 = 33.
    assert done["probe_tokens"] == 33 and done["usage"]["tokens"] == 319
    assert len(port.calls) == 29


def test_a_live_round_is_estimated_from_what_its_models_were_charged_before(client):
    from fakes import FakePort, answer_with
    client.app.state.engine.model_port = FakePort(answer=lambda profile, messages, schema: answer_with(
        {"finding_ids": ["ast:eval:app.py:2"], "rationale": "Fake port answer, not a real model result"}, tokens=11))
    models = saved_models(client)
    first = client.post("/api/calibration-rounds", json=live_round(models)).json()
    # No round has asked these models yet, so there is nothing to estimate from.
    assert first["estimated_tokens"] is None
    client.post(f"/api/calibration-rounds/{first['id']}/start", json={"confirmed_max_round_tokens": 1680000})
    assert finished(client, first["id"])["status"] == "completed"
    second = client.post("/api/calibration-rounds", json=live_round(models)).json()
    # Every step the first round sent was charged 11, and the second asks the same 2 samples x 13 model steps.
    assert second["estimated_tokens"] == 286


def test_a_live_round_is_not_estimated_from_a_model_that_only_shares_its_model_id(client):
    answering_port(client)
    first = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    client.post(f"/api/calibration-rounds/{first['id']}/start", json={"confirmed_max_round_tokens": 1680000})
    assert finished(client, first["id"])["status"] == "completed"
    # The same model_ids behind another endpoint are other models, as heterogeneous_ready tells them apart:
    # what the first round's models were charged says nothing about these.
    elsewhere = save_profiles(client, [profile(alias, id=f"elsewhere-{alias}", endpoint="http://127.0.0.1:9998/v1")
                                       for alias in "abc"])
    body = live_round(elsewhere) | {"allowed_model_origins": ["http://127.0.0.1:9998"]}
    second = client.post("/api/calibration-rounds", json=body)
    assert second.status_code == 201, second.text
    assert second.json()["estimated_tokens"] is None


@pytest.mark.parametrize("origins", ["missing", []])
def test_a_live_round_states_which_model_origins_it_may_reach(client, origins):
    # As with the data policy, the endpoints a round may send to are chosen each time; an empty list would refuse them all.
    body = live_round(saved_models(client))
    if origins == "missing":
        del body["allowed_model_origins"]
    else:
        body["allowed_model_origins"] = origins
    response = client.post("/api/calibration-rounds", json=body)
    assert response.status_code == 422
    assert response.json()["detail"] == "A live round lists the model origins it may reach"


def save_profiles(client, profiles):
    for profile in profiles:
        assert client.put(f"/api/models/{profile['id']}", json=profile).status_code == 200
    return {alias: profile["id"] for alias, profile in zip("abc", profiles)}


def profile(alias, **changes):
    return {"id": f"reviewer-{alias}", "role": "reviewer", "provider": "openai_compatible", "model_id": f"test-{alias}",
            "family": f"family-{alias}", "endpoint": "http://127.0.0.1:9999/v1", "credential_env": "", "max_output_tokens": 1000} | changes


@pytest.mark.parametrize("lineup, detail", [
    # The heterogeneous and debate arms tell families apart without regard to case, as the engine does.
    ([profile("a", family="OpenAI"), profile("b", family="openai"), profile("c")],
     "a, b and c must be three saved models of three different families"),
    # Three settings that send the same request are one model, whatever family each names.
    ([profile("a", model_id="same"), profile("b", model_id="same"), profile("c", model_id="same")],
     "a, b and c must be three saved models of three different families"),
    ([profile("a", provider="demo"), profile("b"), profile("c")], "A live round asks real providers, not the demo"),
])
def test_a_live_round_is_refused_at_creation_for_what_the_engine_would_refuse_when_it_ran(client, lineup, detail):
    response = client.post("/api/calibration-rounds", json=live_round(save_profiles(client, lineup)))
    assert response.status_code == 422
    assert response.json()["detail"] == detail


def answering_port(client, tokens=11):
    from fakes import FakePort, answer_with
    port = FakePort(answer=lambda profile, messages, schema: answer_with(
        {"finding_ids": ["ast:eval:app.py:2"], "rationale": "Fake port answer, not a real model result"}, tokens=tokens))
    client.app.state.engine.model_port = port
    return port


def test_the_probes_come_out_of_the_limit_the_operator_confirmed(client):
    answering_port(client, tokens=30000)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    # The least the start accepts: three probes at 30000 each and one job's 120000. The probes charge 3 x 30000 = 90000,
    # leaving the jobs 120000: the first job (single_b, one step of 30000) meets that exactly and runs; the second
    # would need 30000 + 120000 and does not. Without the probes taken out, 210000 would have let it start.
    client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 210000})
    done = finished(client, created["id"])
    assert [r["issues"] == ["Round token limit reached"] for r in done["records"]] == [False] + [True] * 13
    assert done["usage"]["tokens"] == 120000


def test_a_round_whose_limit_the_probes_could_use_up_is_refused_before_any_probe(client):
    port = answering_port(client)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    # A limit the probes alone could spend is refused before they run, so it costs nothing.
    response = client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 33})
    assert response.status_code == 409
    assert response.json()["detail"] == "The confirmed token limit cannot pay for the probes and one job, so the round was not started"
    assert port.calls == []
    after = client.get(f"/api/calibration-rounds/{created['id']}").json()
    assert after["status"] == "created" and after.get("probe_tokens", 0) == 0


def test_a_live_round_is_not_started_when_its_limit_cannot_pay_for_the_probes_and_one_job(client):
    port = answering_port(client)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    # Each of the three probes may spend 30000, and one live job holds 120000: 3 x 30000 + 120000 = 210000 at the least.
    response = client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 209999})
    assert response.status_code == 409
    assert response.json()["detail"] == "The confirmed token limit cannot pay for the probes and one job, so the round was not started"
    assert response.json()["detail_zh"] == "確認的 token 上限不夠支付試探與一個工作，所以沒有開跑"
    # Refused before any model is asked, so nothing was spent.
    assert port.calls == []
    after = client.get(f"/api/calibration-rounds/{created['id']}").json()
    assert after["status"] == "created" and after.get("probe_tokens", 0) == 0


def test_a_round_that_asks_no_model_needs_one_jobs_allocation_to_start(client):
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    # No probes: a synthetic job holds the default budget's 12000, so 11999 starts no job and is refused.
    refused = client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 11999})
    assert refused.status_code == 409
    assert refused.json()["detail"] == "The confirmed token limit cannot pay for the probes and one job, so the round was not started"
    assert client.get(f"/api/calibration-rounds/{created['id']}").json()["status"] == "created"
    # 12000 is one job's whole allocation, so the round starts.
    assert client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 12000}).status_code == 202
    finished(client, created["id"])


def test_a_round_started_twice_at_once_starts_and_is_probed_once(client):
    import asyncio
    import threading
    from fakes import FakePort, answer_with
    gate, asked = threading.Event(), []
    async def answer(profile, messages, schema):
        asked.append(profile["id"])
        # The first probe waits here, so the first start is still probing when the second arrives.
        await asyncio.to_thread(gate.wait, 10)
        return answer_with({"finding_ids": [], "rationale": "Fake port answer, not a real model result"}, tokens=11)
    client.app.state.engine.model_port = FakePort(answer=answer)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    start = f"/api/calibration-rounds/{created['id']}/start"
    first = {}
    worker = threading.Thread(target=lambda: first.update(response=client.post(start, json={"confirmed_max_round_tokens": 1680000})))
    worker.start()
    deadline = time.monotonic() + 10
    while not asked and time.monotonic() < deadline:
        time.sleep(0.01)
    second = client.post(start, json={"confirmed_max_round_tokens": 1680000})
    gate.set()
    worker.join(10)
    assert second.status_code == 409 and second.json()["detail"] == "Calibration round already started"
    assert first["response"].status_code == 202
    finished(client, created["id"])
    # One set of probes, a then b then c, each asked once; the round's own steps follow on the same port.
    assert asked[:3] == ["reviewer-a", "reviewer-b", "reviewer-c"] and client.get(f"/api/calibration-rounds/{created['id']}").json()["probe_tokens"] == 33


def test_a_live_round_whose_probe_breaks_ends_failed_instead_of_hanging_as_starting(client, tmp_path, monkeypatch):
    import shutil
    from vibe_audit import calibration_api
    answering_port(client)
    datasets = tmp_path / "datasets"
    datasets.mkdir()
    shutil.copy(calibration_api.DATASETS / "synthetic-v1.json", datasets / "synthetic-v1.json")
    monkeypatch.setattr(calibration_api, "DATASETS", datasets)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    # The probe reads the dataset for its question; broken now, it raises before any model is asked.
    (datasets / "synthetic-v1.json").write_text("{", encoding="utf-8")
    response = client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 1680000})
    assert response.status_code == 409
    after = client.get(f"/api/calibration-rounds/{created['id']}").json()
    assert after["status"] == "failed"
    assert after["error"] == "Calibration round stopped by an unexpected error; the local diagnostics log has where"


def test_a_probe_that_breaks_mid_call_keeps_what_the_others_spent_and_marks_the_rest_unknown(client):
    from fakes import FakePort, answer_with
    async def answer(profile, messages, schema):
        if profile["id"] == "reviewer-b":
            raise RuntimeError("port bug, not a model's answer")
        return answer_with({"finding_ids": [], "rationale": "Fake port answer, not a real model result"}, tokens=11)
    client.app.state.engine.model_port = FakePort(answer=answer)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    response = client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 1680000})
    assert response.status_code == 409
    after = client.get(f"/api/calibration-rounds/{created['id']}").json()
    assert after["status"] == "failed"
    # a's probe was charged 11 and that is known; what b's call in flight spent was never metered.
    assert after["usage"] == {"tokens": 11, "tokens_known": False}


def test_a_live_round_whose_run_breaks_ends_failed_with_its_probes_known_and_the_rest_unknown(client, tmp_path, monkeypatch):
    import shutil
    from fakes import FakePort, answer_with
    from vibe_audit import calibration_api
    datasets = tmp_path / "datasets"
    datasets.mkdir()
    shutil.copy(calibration_api.DATASETS / "synthetic-v1.json", datasets / "synthetic-v1.json")
    monkeypatch.setattr(calibration_api, "DATASETS", datasets)
    async def answer(profile, messages, schema):
        if profile["id"] == "reviewer-c":
            # The probes have read the dataset by now; the run reads it again, finds it broken, and raises.
            (datasets / "synthetic-v1.json").write_text("{", encoding="utf-8")
        return answer_with({"finding_ids": [], "rationale": "Fake port answer, not a real model result"}, tokens=11)
    client.app.state.engine.model_port = FakePort(answer=answer)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    assert client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 1680000}).status_code == 202
    done = finished(client, created["id"])
    assert done["status"] == "failed"
    # The three probes were charged 3 x 11 = 33, and that is known; a live run that breaks may have had a model call
    # in flight, so the rest is not.
    assert done["usage"] == {"tokens": 33, "tokens_known": False}


def held_port(client):
    """A port that answers the three probes at once, then holds the round's first step until the test lets it go."""
    import asyncio
    import threading
    from fakes import FakePort, answer_with
    gate, asked = threading.Event(), []
    async def answer(profile, messages, schema):
        asked.append(profile["id"])
        if len(asked) > 3:
            await asyncio.to_thread(gate.wait, 10)
        return answer_with({"finding_ids": ["ast:eval:app.py:2"], "rationale": "Fake port answer, not a real model result"}, tokens=11)
    client.app.state.engine.model_port = FakePort(answer=answer)
    return gate, asked


def running_round(client, models):
    """A live round started and held on its first job's step."""
    gate, asked = held_port(client)
    created = client.post("/api/calibration-rounds", json=live_round(models)).json()
    assert client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 1680000}).status_code == 202
    deadline = time.monotonic() + 10
    while len(asked) < 4 and time.monotonic() < deadline:
        time.sleep(0.01)
    return created["id"], gate


def test_a_cancelled_round_finishes_the_job_it_is_in_and_starts_no_other(client):
    round_id, gate = running_round(client, saved_models(client))
    try:
        response = client.post(f"/api/calibration-rounds/{round_id}/cancel")
    finally:
        gate.set()
    assert response.status_code == 202, response.text
    done = finished(client, round_id)
    # The round was held on single_b's only step: that job completes, the other 13 never start.
    assert done["status"] == "incomplete"
    assert done["records"][0]["status"] == "completed"
    assert [r["issues"] == ["Round cancelled"] for r in done["records"]] == [False] + [True] * 13
    assert client.post(f"/api/calibration-rounds/{round_id}/cancel").status_code == 409


def test_one_calibration_round_runs_at_a_time(client):
    models = saved_models(client)
    first, gate = running_round(client, models)
    try:
        second = client.post("/api/calibration-rounds", json=live_round(models)).json()
        refused = client.post(f"/api/calibration-rounds/{second['id']}/start", json={"confirmed_max_round_tokens": 1680000})
        assert refused.status_code == 409 and refused.json()["detail"] == "Another calibration round is running"
        assert client.get(f"/api/calibration-rounds/{second['id']}").json()["status"] == "created"
    finally:
        gate.set()
    assert finished(client, first)["status"] == "completed"
    # Once the first has ended, the second may start.
    assert client.post(f"/api/calibration-rounds/{second['id']}/start", json={"confirmed_max_round_tokens": 1680000}).status_code == 202
    finished(client, second["id"])


def test_a_round_left_running_by_a_restart_ends_incomplete_and_lets_the_next_one_start(client, new_app):
    round_id, gate = running_round(client, saved_models(client))
    try:
        # A second controller on the same data directory stands in for the one that restarts; the first one's run
        # is still held on its first job's step, as a process that died mid-round would have left it.
        restarted = new_app()
        with TestClient(restarted) as again:
            again.headers["X-CSRF-Token"] = again.get(
                "/api/session", headers={"X-VibeAudit-Token": restarted.state.session_token}).json()["csrf_token"]
            after = again.get(f"/api/calibration-rounds/{round_id}").json()
            assert after["status"] == "incomplete"
            assert after["error"] == "Controller restarted during the calibration round; start a new round"
            assert after["error_zh"] == "控制器在校準輪次進行中重新啟動；請開始新的一輪"
            # The three probes answered 11 tokens each and no job ended, so 33 is what is known; the job held at the
            # restart may have spent more that was never recorded.
            assert after["usage"] == {"tokens": 33, "tokens_known": False}
            # Nothing is running any more, so a new round may start.
            created = again.post("/api/calibration-rounds", json=SYNTHETIC).json()
            assert again.post(f"/api/calibration-rounds/{created['id']}/start",
                              json={"confirmed_max_round_tokens": 168000}).status_code == 202
            assert finished(again, created["id"])["status"] == "completed"
    finally:
        gate.set()


def probing_round(client):
    """A live round whose start is held on its first probe, its start request sent from a thread of its own because
    it waits on its probes. The caller lets the gate go, then joins the thread."""
    import asyncio
    import threading
    from fakes import FakePort, answer_with
    gate, asked = threading.Event(), []
    async def answer(profile, messages, schema):
        asked.append(profile["id"])
        await asyncio.to_thread(gate.wait, 10)
        return answer_with({"finding_ids": [], "rationale": "Fake port answer, not a real model result"}, tokens=11)
    client.app.state.engine.model_port = FakePort(answer=answer)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    sending = threading.Thread(target=client.post, args=(f"/api/calibration-rounds/{created['id']}/start",),
                               kwargs={"json": {"confirmed_max_round_tokens": 1680000}})
    sending.start()
    deadline = time.monotonic() + 10
    while not asked and time.monotonic() < deadline:
        time.sleep(0.01)
    return created, gate, sending


def test_a_round_cancelled_while_its_probes_run_stops_after_the_one_in_flight_and_can_start_again(client):
    import asyncio
    import threading
    from fakes import FakePort, answer_with
    gate = threading.Event()
    async def answer(profile, messages, schema):
        await asyncio.to_thread(gate.wait, 10)
        return answer_with({"finding_ids": [], "rationale": "Fake port answer, not a real model result"}, tokens=11)
    port = client.app.state.engine.model_port = FakePort(answer=answer)
    created = client.post("/api/calibration-rounds", json=live_round(saved_models(client))).json()
    start = f"/api/calibration-rounds/{created['id']}/start"
    got = {}
    sending = threading.Thread(target=lambda: got.update(response=client.post(start, json={"confirmed_max_round_tokens": 1680000})))
    sending.start()
    try:
        deadline = time.monotonic() + 10
        while not port.calls and time.monotonic() < deadline:
            time.sleep(0.01)
        cancelled = client.post(f"/api/calibration-rounds/{created['id']}/cancel")
    finally:
        gate.set()
        sending.join(20)
    assert cancelled.status_code == 202, cancelled.text
    # a's probe was in flight and runs to its end; b and c are never asked, and no job starts.
    assert got["response"].status_code == 409
    assert got["response"].json()["detail"] == "Calibration round cancelled before it started"
    assert got["response"].json()["detail_zh"] == "校準輪次在開跑之前就被取消了"
    assert len(port.calls) == 1
    after = client.get(f"/api/calibration-rounds/{created['id']}").json()
    assert after["status"] == "created" and after["probe_tokens"] == 11
    # Back to created, it can be started again.
    assert client.post(start, json={"confirmed_max_round_tokens": 1680000}).status_code == 202
    finished(client, created["id"])


def test_a_round_left_probing_by_a_restart_ends_incomplete_too(client, new_app):
    created, gate, sending = probing_round(client)
    try:
        restarted = new_app()
        with TestClient(restarted) as again:
            again.headers["X-CSRF-Token"] = again.get(
                "/api/session", headers={"X-VibeAudit-Token": restarted.state.session_token}).json()["csrf_token"]
            after = again.get(f"/api/calibration-rounds/{created['id']}").json()
            assert after["status"] == "incomplete"
            # No probe had answered, so nothing is known to be charged, and the probe in flight may have spent some.
            assert after["usage"] == {"tokens": 0, "tokens_known": False}
    finally:
        gate.set()
        sending.join(20)


def operator(app):
    """A client of app with the operator's session and CSRF token; the caller enters and exits it."""
    client = TestClient(app)
    client.__enter__()
    client.headers["X-CSRF-Token"] = client.get(
        "/api/session", headers={"X-VibeAudit-Token": app.state.session_token}).json()["csrf_token"]
    return client


def test_a_console_shut_down_mid_round_stops_it_and_saves_it_before_closing(new_app):
    import threading
    first = operator(new_app())
    round_id, gate = running_round(first, saved_models(first))
    # The held step is let go only after shutdown has begun, so the round is still in its first job when it is asked
    # to stop; a shutdown that closed the store under it would crash the process instead.
    threading.Timer(1.0, gate.set).start()
    first.__exit__(None, None, None)
    again = operator(new_app())
    try:
        after = again.get(f"/api/calibration-rounds/{round_id}").json()
        # Stopped as a cancel stops it: single_b's job completes, the other 13 never start, and all of it is known.
        assert after["status"] == "incomplete" and "error" not in after
        assert [r["issues"] == ["Round cancelled"] for r in after["records"]] == [False] + [True] * 13
        assert after["usage"]["tokens"] > 33 and "tokens_known" not in after["usage"]
    finally:
        again.__exit__(None, None, None)


def unmeasured(value):
    """value without the wall-clock measurements, the only fields two runs of the same round write differently."""
    if isinstance(value, dict):
        return {k: unmeasured(v) for k, v in value.items() if k not in {"latency_seconds", "measured_wall_seconds"}}
    if isinstance(value, list):
        return [unmeasured(v) for v in value]
    return value


def test_a_finished_round_exports_what_the_cli_writes_for_the_same_round(client, tmp_path):
    import json
    import os
    import subprocess
    import sys
    from vibe_audit import calibration_api
    cli = tmp_path / "cli"
    subprocess.run([sys.executable, "-m", "vibe_audit.benchmark", "--dataset", str(calibration_api.DATASETS / "synthetic-v1.json"),
                    "--output", str(cli), "--mode", "synthetic", "--split", "test", "--seed", "731", "--repetitions", "1",
                    "--max-round-tokens", "168000"], check=True, capture_output=True, env=os.environ | {"PYTHONPATH": "backend"})
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 168000})
    finished(client, created["id"])
    report = client.get(f"/api/calibration-rounds/{created['id']}/export", params={"file": "report.json"})
    assert report.status_code == 200, report.text
    assert report.headers["content-disposition"] == f'attachment; filename="{created["id"]}-report.json"'
    assert unmeasured(report.json()) == unmeasured(json.loads((cli / "report.json").read_text(encoding="utf-8")))
    results = client.get(f"/api/calibration-rounds/{created['id']}/export", params={"file": "results.jsonl"})
    assert results.status_code == 200, results.text
    assert results.headers["content-disposition"] == f'attachment; filename="{created["id"]}-results.jsonl"'
    # One JSON record per line, each line ended, as the CLI writes them.
    assert results.text.endswith("\n")
    assert unmeasured([json.loads(line) for line in results.text.splitlines()]) == unmeasured(
        [json.loads(line) for line in (cli / "results.jsonl").read_text(encoding="utf-8").splitlines()])


def test_only_a_round_with_a_report_exports_and_only_the_two_files_the_cli_writes(client, tmp_path, monkeypatch):
    import shutil
    from vibe_audit import calibration_api
    datasets = tmp_path / "datasets"
    datasets.mkdir()
    shutil.copy(calibration_api.DATASETS / "synthetic-v1.json", datasets / "synthetic-v1.json")
    monkeypatch.setattr(calibration_api, "DATASETS", datasets)
    waiting = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    broken = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    # Broken after creation, the second round's run raises and ends failed, with no report.
    (datasets / "synthetic-v1.json").write_text("{", encoding="utf-8")
    client.post(f"/api/calibration-rounds/{broken['id']}/start", json={"confirmed_max_round_tokens": 168000})
    assert finished(client, broken["id"])["status"] == "failed"
    for round_id in (waiting["id"], broken["id"]):
        refused = client.get(f"/api/calibration-rounds/{round_id}/export", params={"file": "report.json"})
        assert refused.status_code == 409 and refused.json()["detail"] == "Calibration round has no report to export"
        assert refused.json()["detail_zh"] == "校準輪次還沒有可以匯出的報告"
    assert client.get(f"/api/calibration-rounds/{waiting['id']}/export", params={"file": "../store.db"}).status_code == 422
    assert client.get("/api/calibration-rounds/round-unknown/export", params={"file": "report.json"}).status_code == 404


def test_a_deleted_round_is_gone_from_the_list_and_every_route(client):
    kept = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    done = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    client.post(f"/api/calibration-rounds/{done['id']}/start", json={"confirmed_max_round_tokens": 168000})
    finished(client, done["id"])
    response = client.post(f"/api/calibration-rounds/{done['id']}/delete")
    assert response.status_code == 200, response.text
    assert response.json() == {"deleted": done["id"]}
    assert client.get(f"/api/calibration-rounds/{done['id']}").status_code == 404
    assert client.get(f"/api/calibration-rounds/{done['id']}/export", params={"file": "report.json"}).status_code == 404
    assert [r["id"] for r in client.get("/api/calibration-rounds").json()["rounds"]] == [kept["id"]]
    assert client.post(f"/api/calibration-rounds/{done['id']}/delete").status_code == 404


def test_a_running_round_is_not_deleted(client):
    round_id, gate = running_round(client, saved_models(client))
    try:
        refused = client.post(f"/api/calibration-rounds/{round_id}/delete")
        assert refused.status_code == 409
        assert refused.json()["detail"] == "Stop the calibration round before deleting it"
        assert refused.json()["detail_zh"] == "請先停止校準輪次再刪除"
        assert client.get(f"/api/calibration-rounds/{round_id}").json()["status"] == "running"
    finally:
        gate.set()
    finished(client, round_id)


def test_a_round_being_probed_is_not_deleted(client):
    created, gate, sending = probing_round(client)
    try:
        assert client.post(f"/api/calibration-rounds/{created['id']}/delete").status_code == 409
    finally:
        gate.set()
        sending.join(20)
    finished(client, created["id"])


def sent(response):
    """The id and event lines of an event stream, in order, with each record event's data."""
    import json
    lines, data = [], []
    for line in response.text.splitlines():
        if line.startswith(("id:", "event:")):
            lines.append(line)
        elif line.startswith("data:") and lines and lines[-1] == "event: record":
            data.append(json.loads(line[len("data:"):]))
    return lines, data


def test_a_round_streams_each_job_record_as_it_is_saved_and_then_done(client):
    import threading
    round_id, gate = running_round(client, saved_models(client))
    # Let go of the held step once the stream is open; its first read finds no job ended yet.
    threading.Timer(0.5, gate.set).start()
    started = time.monotonic()
    try:
        response = client.get(f"/api/calibration-rounds/{round_id}/events")
    finally:
        gate.set()
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/event-stream")
    lines, records = sent(response)
    # 14 jobs, each sent once as its record is saved, numbered from 1, then the end.
    assert lines == [line for n in range(1, 15) for line in (f"id: {n}", "event: record")] + ["event: done"]
    assert records == client.get(f"/api/calibration-rounds/{round_id}").json()["records"]
    # Woken by the saves, not by a heartbeat, which comes every 15 seconds.
    assert time.monotonic() - started < 5


def test_a_round_stream_resumes_after_the_last_record_its_reader_saw(client):
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 168000})
    records = finished(client, created["id"])["records"]
    events = f"/api/calibration-rounds/{created['id']}/events"
    lines, sent_records = sent(client.get(events, headers={"Last-Event-ID": "12"}))
    assert lines == ["id: 13", "event: record", "id: 14", "event: record", "event: done"]
    assert sent_records == records[12:]
    # A cursor that is no number reads from the start; one past every record there can be sends only the end.
    assert sent(client.get(events, headers={"Last-Event-ID": "soon"}))[0][:2] == ["id: 1", "event: record"]
    assert sent(client.get(events, headers={"Last-Event-ID": "99999999999999999999"}))[0] == ["event: done"]


def test_a_round_stream_ends_when_its_session_does(client, monkeypatch):
    from vibe_audit import api
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    # Each clock read moves a third of the idle limit, so a session opened now outlives its stream by a few reads; a
    # created round's stream stays open until it starts, so only the session's end can close it.
    ticks = [0]
    def clock():
        ticks[0] += 1
        return 1000.0 + ticks[0] * api.SESSION_IDLE_SECONDS / 3
    monkeypatch.setattr(api, "clock", clock)
    monkeypatch.setattr(api, "HEARTBEAT_SECONDS", .05)
    reader = TestClient(client.app)
    reader.headers["X-CSRF-Token"] = reader.get(
        "/api/session", headers={"X-VibeAudit-Token": client.app.state.session_token}).json()["csrf_token"]
    response = reader.get(f"/api/calibration-rounds/{created['id']}/events")
    assert response.status_code == 200
    assert response.text.rstrip().endswith("event: expired\ndata: {}")
    assert "event: done" not in response.text


def test_a_round_stream_is_refused_for_an_unknown_round_and_past_the_stream_limit(client, monkeypatch):
    from vibe_audit import api
    assert client.get("/api/calibration-rounds/round-unknown/events").status_code == 404
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    # The same limit as a run's streams: with none left for this session, the stream is not opened.
    monkeypatch.setattr(api, "MAX_STREAMS_PER_SESSION", 0)
    refused = client.get(f"/api/calibration-rounds/{created['id']}/events")
    assert refused.status_code == 429 and refused.json()["detail"] == "Too many active event streams"


def test_a_round_stream_ends_when_its_round_is_deleted(client):
    import threading
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    # A created round's stream stays open until the round starts; deleted instead, it has no more to send.
    got = {}
    reading = threading.Thread(target=lambda: got.update(response=client.get(f"/api/calibration-rounds/{created['id']}/events")))
    reading.start()
    time.sleep(0.5)
    started = time.monotonic()
    assert client.post(f"/api/calibration-rounds/{created['id']}/delete").status_code == 200
    reading.join(20)
    assert sent(got["response"])[0] == ["event: done"]
    # Woken by the delete, not by a heartbeat, which comes every 15 seconds.
    assert time.monotonic() - started < 5


# The middleware refuses every /api/ path first: 401 without a session, 403 without its CSRF token. With it let
# through, the router's own check still refuses both, as Local session required (401): a router mounted where the
# middleware's path test misses it is still the operator's only.
@pytest.mark.parametrize("credentials,middleware,status", [("none", True, 401), ("session_without_csrf", True, 403),
                                                          ("none", False, 401), ("session_without_csrf", False, 401)])
def test_every_calibration_round_route_refuses_a_request_without_the_operators_session_and_csrf_token(
        client, monkeypatch, credentials, middleware, status):
    from vibe_audit import api
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    # Each route with a request that the operator's session would have had carried out, so a refusal is the session's.
    requests = {
        ("get", "/api/calibration-rounds/datasets"): {},
        ("get", "/api/calibration-rounds"): {},
        ("post", "/api/calibration-rounds"): {"json": SYNTHETIC},
        ("get", "/api/calibration-rounds/{round_id}"): {},
        ("post", "/api/calibration-rounds/{round_id}/start"): {"json": {"confirmed_max_round_tokens": 168000}},
        ("post", "/api/calibration-rounds/{round_id}/cancel"): {},
        ("get", "/api/calibration-rounds/{round_id}/export"): {"params": {"file": "report.json"}},
        ("get", "/api/calibration-rounds/{round_id}/events"): {},
        ("post", "/api/calibration-rounds/{round_id}/delete"): {},
    }
    # Every route the router serves is here, so one added later is checked too, or this fails until it is.
    served = {(method, path) for path, operations in client.app.openapi()["paths"].items()
              if path.startswith("/api/calibration-rounds") for method in operations}
    assert served == set(requests)
    if not middleware:
        async def let_through(self, request):
            return None
        monkeypatch.setattr(api._Console, "guard", let_through)
    stranger = TestClient(client.app)
    if credentials == "session_without_csrf":
        # A session of its own, as another page in the browser would hold, without the CSRF token from its storage.
        stranger.get("/api/session", headers={"X-VibeAudit-Token": client.app.state.session_token})
    for (method, path), options in requests.items():
        response = getattr(stranger, method)(path.format(round_id=created["id"]), **options)
        assert response.status_code == status, (method, path, response.text)
        if not middleware:
            assert response.json()["detail"] == "Local session required"
    # Nothing was created, started or deleted.
    assert client.get("/api/calibration-rounds").json()["rounds"] == [created]


@pytest.mark.parametrize("body", [{}, {"confirmed_max_round_tokens": 0}])
def test_a_round_is_not_started_without_a_token_limit_the_operator_confirmed(client, body):
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    response = client.post(f"/api/calibration-rounds/{created['id']}/start", json=body)
    assert response.status_code == 422
    assert client.get(f"/api/calibration-rounds/{created['id']}").json()["status"] == "created"


def test_a_round_starts_while_a_run_is_running_and_leaves_the_run_alone(client, monkeypatch):
    from vibe_audit.domain import RunInput
    engine = client.app.state.engine
    run = engine.create(RunInput(name="Running beside a calibration round"))
    run["status"] = "running"
    engine.store.save(run)
    # The engine holds an attempt for this run, as it does for a run in progress.
    monkeypatch.setattr(engine, "executing", lambda run_id: run_id == run["id"])
    created = client.post("/api/calibration-rounds", json=SYNTHETIC).json()
    assert client.post(f"/api/calibration-rounds/{created['id']}/start", json={"confirmed_max_round_tokens": 168000}).status_code == 202
    assert finished(client, created["id"])["status"] == "completed"
    assert client.get(f"/api/runs/{run['id']}").json()["status"] == "running"
