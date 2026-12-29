"""Calibration rounds through the console API: the benchmark run from the workbench, behind the operator's session."""
import time

import pytest
from fastapi.testclient import TestClient

from vibe_audit.api import create_app


@pytest.fixture(autouse=True)
def private_store(monkeypatch):
    # create_app falls back to this variable, and integration runs point it at the shared test database.
    monkeypatch.delenv("VIBEAUDIT_DATABASE_URL", raising=False)


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path, testing=True)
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
        if current["status"] not in {"created", "running"}:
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
