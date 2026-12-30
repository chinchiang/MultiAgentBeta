import json
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.parametrize(
    "age,elapsed,passed", [(60, 180, True), (61, 1, False), (1, 181, False), (-1, 1, False), (1, -1, False)]
)
def test_recovery_budget(tmp_path, age, elapsed, passed):
    path = Path("scripts/recovery-budget.py")
    result = subprocess.run(
        [sys.executable, str(path), "100", str(100 + age), str(100 + age + elapsed)],
        capture_output=True,
        text=True,
    )
    receipt = json.loads(result.stdout)
    assert receipt["rto_seconds"] == elapsed
    assert receipt["rpo_seconds"] == age
    assert receipt["passed"] is passed
    assert result.returncode == (0 if passed else 1)


def test_cross_host_rejects_replay_and_incomplete_wal():
    import runpy

    verify = runpy.run_path("scripts/pitr-drill.py")["verify_cut"]
    cut = dict(source="one", run="123-1", commits=24, point=100, loss=107)
    verify(cut, "two", "123-1", (24, 1, 24), 110)
    for change in (dict(source="two"), dict(run="123-2"), dict(point=108), dict(loss=111)):
        with pytest.raises(ValueError):
            verify({**cut, **change}, "two", "123-1", (24, 1, 24), 110)
    for rows in ((23, 1, 23), (25, 1, 25), (24, 2, 25), (0, None, None)):
        with pytest.raises(ValueError):
            verify(cut, "two", "123-1", rows, 110)


@pytest.mark.skipif(sys.platform != "linux", reason="The PITR runners use Linux OpenSSL")
def test_only_recipient_can_open_intact_snapshot(tmp_path):
    import runpy

    drill = runpy.run_path("scripts/pitr-drill.py")
    source = tmp_path / "source"
    recipient = tmp_path / "receiver"
    other = tmp_path / "other"
    for directory in (source, recipient, other):
        directory.mkdir()
    for name in ("cap", "password", "cut", "tables", "evidence", "physical.tar.gz"):
        (source / name).write_bytes(b"synthetic record")
    drill["keypair"](recipient)
    drill["keypair"](other)
    (source / "public.pem").write_bytes((recipient / "public.pem").read_bytes())
    drill["seal"](source, source)
    data = (source / "snapshot.cms").read_bytes()
    assert b"synthetic record" not in data
    assert not (source / "key.pem").exists()
    for directory, payload in [(other, data), (recipient, data[:-1] + bytes([data[-1] ^ 1]))]:
        (directory / "snapshot.cms").write_bytes(payload)
        with pytest.raises(subprocess.CalledProcessError):
            drill["unseal"](directory, directory)
        assert not (directory / "evidence").exists()
    (recipient / "snapshot.cms").write_bytes(data)
    drill["unseal"](recipient, recipient)
    assert (recipient / "evidence").read_bytes() == b"synthetic record"


def test_integration_shares_only_public_key_ciphertext_and_digest():
    import yaml

    jobs = yaml.safe_load(Path(".github/workflows/integration.yml").read_text(encoding="utf-8"))["jobs"]
    drill = jobs["pitr"]
    assert set(drill["strategy"]["matrix"]["role"]) == {"receiver", "source"}
    assert drill["permissions"] == {"contents": "read", "actions": "read"}
    uploads = [step for step in drill["steps"] if step.get("uses", "").startswith("actions/upload-artifact@")]
    assert [(step["if"], step["with"]["path"]) for step in uploads] == [
        ("matrix.role == 'receiver'", "${{ env.DRILL }}/public.pem"),
        ("matrix.role == 'source'", "${{ env.DRILL }}/snapshot.cms"),
        ("matrix.role == 'source'", "${{ env.DRILL }}/snapshot.sha256"),
        ("matrix.role == 'receiver'", "${{ env.DRILL }}/recovery.json"),
    ]
    assert all(step["with"]["retention-days"] == 1 for step in uploads)
    assert jobs["docker"]["needs"] == "pitr"
    gate = jobs["docker"]["steps"][0]
    assert gate["env"]["RESULT"] == "${{ needs.pitr.result }}"
    assert gate["run"] == 'test "$RESULT" = success'


def assert_asked_again_after_one_wait(steps, downloads, after_index, before_index):
    """Two identical downloads between the steps at after_index and before_index: the first may fail, and only then one
    step sleeps and the second asks again, which may not. Returns the sleeping steps."""
    first, second = downloads
    assert after_index < first < second < before_index
    assert steps[first]["continue-on-error"] is True
    failed = f"steps.{steps[first]['id']}.outcome == 'failure'"
    waits = [s for s in steps[first + 1:second] if "sleep" in s.get("run", "")]
    assert len(waits) == 1 and waits[0]["if"] == failed
    assert steps[second]["if"] == failed and "continue-on-error" not in steps[second]
    assert steps[first]["uses"] == steps[second]["uses"] and steps[first]["with"] == steps[second]["with"]
    return waits


def test_the_recovery_drill_waits_and_asks_again_when_its_own_upload_is_not_listed_yet():
    # The artifact service can answer "Artifact not found" for an upload that finished the same second (PR #241, run
    # 51963639396): the first download may fail, and only then the job waits and downloads once more.
    import yaml

    steps = yaml.safe_load(Path(".github/workflows/integration.yml").read_text(encoding="utf-8"))["jobs"]["docker"]["steps"]
    name = "recovery-${{ github.run_id }}-${{ github.run_attempt }}"
    upload = next(i for i, s in enumerate(steps) if s.get("uses", "").startswith("actions/upload-artifact@") and s["with"]["name"] == name)
    downloads = [i for i, s in enumerate(steps) if s.get("uses", "").startswith("actions/download-artifact@") and s["with"]["name"] == name]
    restore = next(i for i, s in enumerate(steps) if "recovery-drill.sh restore" in s.get("run", ""))
    assert_asked_again_after_one_wait(steps, downloads, upload, restore)


def test_the_cross_host_drill_waits_and_asks_again_when_the_other_hosts_upload_is_listed_but_not_found():
    # Run 52686901662: the artifact list showed recipient-52686901662-1, and a download the same second still answered
    # "Artifact not found". Each download of the other host's artifact may fail once, and only then waits and asks again.
    import yaml

    job = yaml.safe_load(Path(".github/workflows/integration.yml").read_text(encoding="utf-8"))["jobs"]["pitr"]
    steps = job["steps"]
    # The source waits for the receiver's recipient key, and the receiver for the source's handoff.
    assert job["env"]["PEER"] == "${{ matrix.role == 'source' && 'recipient' || 'handoff' }}"
    wait = next(i for i, s in enumerate(steps) if s.get("name") == "Wait for the other host's artifact in this attempt")
    restore = next(i for i, s in enumerate(steps) if s.get("name") == "Verify WAL recovery on a different host")
    # The source's recipient key and the receiver's handoff share one step; the receiver's snapshot has its own.
    for name in ("${{ env.PEER }}-${{ env.ATTEMPT }}", "snapshot-${{ env.ATTEMPT }}"):
        downloads = [i for i, s in enumerate(steps) if s.get("uses", "").startswith("actions/download-artifact@") and s["with"]["name"] == name]
        [pause] = assert_asked_again_after_one_wait(steps, downloads, wait, restore)
        assert pause["run"] == "sleep 30"


def test_isolated_recovery_receipt_requires_independent_handoff_and_fencing():
    import runpy

    drill = runpy.run_path("scripts/verify-drill.py")
    expected = ("234-2", "a" * 40, "b" * 64)
    receipt = dict(schema=drill["SCHEMA"], environment="synthetic", run=expected[0], commit=expected[1],
                   ciphertext_sha256=expected[2], target="drill_cut", source="c" * 64, receiver="d" * 64,
                   writes=4, point=1, loss=61, ready=241, backup_verified=True, tables_equal=True,
                   evidence_verified=True, lease_fenced=True)
    verify = drill["verify"]
    assert verify(receipt, *expected)["rto_seconds"] == 180
    for change in (dict(source=receipt["receiver"]), dict(environment="production"), dict(run="234-1"),
                   dict(commit="0"*40), dict(ciphertext_sha256="0"*64), dict(target="latest"), dict(writes=0),
                   dict(ready=242), dict(loss=62), dict(point=float("nan")), dict(ready=False),
                   dict(lease_fenced=1), dict(backup_verified=False), dict(tables_equal=False), dict(evidence_verified=False)):
        with pytest.raises(ValueError):
            verify(dict(receipt, **change), *expected)


@pytest.mark.parametrize("failure", ["toomanyrequests: Data limit exceeded", "503 Service Unavailable", "timeout"])
def test_postgres_outage_replays_with_identical_digest_and_verified_local_name(monkeypatch, failure):
    import runpy

    pg = runpy.run_path("scripts/pull-pinned.py")
    calls = []

    def invoke(args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            if failure == "timeout":
                raise subprocess.TimeoutExpired(args, 90)
            return subprocess.CompletedProcess(args, 1, stdout=failure)
        return subprocess.CompletedProcess(args, 0, stdout="ok")

    monkeypatch.setattr(subprocess, "run", invoke)
    monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: json.dumps(["postgres@" + pg["DIGEST"]]))
    assert pg["pull"]() == pg["MIRROR"]
    assert calls == [["docker", "pull", pg["PRIMARY"]], ["docker", "pull", pg["MIRROR"]]]
    assert pg["MIRROR"].split("@")[1] == pg["PRIMARY"].split("@")[1]
    monkeypatch.setenv("VIBEAUDIT_POSTGRES_IMAGE", "postgres:latest")
    with pytest.raises(ValueError):
        pg["selected"]()


def test_postgres_fails_closed_on_trust_errors_and_exhausted_sources(monkeypatch):
    import runpy
    import time

    pg = runpy.run_path("scripts/pull-pinned.py")
    calls = []
    monkeypatch.setattr(time, "sleep", lambda _: None)
    for status, error, count in [(1, "x509: 503", 1), (1, "digest mismatch", 1),
                                  (1, "unauthorized", 1), (1, "429", 4), (0, "", 1)]:
        calls.clear()

        def invoke(args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, status, stdout=error)

        monkeypatch.setattr(subprocess, "run", invoke)
        monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: json.dumps(["postgres@sha256:" + "0"*64]))
        with pytest.raises((RuntimeError, ValueError)):
            pg["pull"]()
        assert len(calls) == count


@pytest.mark.parametrize("name", ["ZAP", "SEMGREP"])
def test_historical_image_outage_preserves_index_and_build_source(monkeypatch, name):
    import runpy

    pinned = runpy.run_path("scripts/pull-pinned.py")
    primary = pinned[name]
    mirror = pinned["MIRRORS"][primary]
    assert primary.split("@")[1] == mirror.split("@")[1]

    def invoke(args, **kwargs):
        return subprocess.CompletedProcess(args, int(args[-1] == primary), stdout="429 Too Many Requests")

    monkeypatch.setattr(subprocess, "run", invoke)
    monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: json.dumps([mirror.removeprefix("docker.io/")]))
    assert pinned["pull"](primary) == mirror
    if name == "SEMGREP":
        recipe = pinned["semgrep_recipe"](mirror)
        assert f"FROM {mirror} AS upstream" in recipe
        assert f'base.name="{primary}"' in recipe
    else:
        with pytest.raises(ValueError):
            pinned["semgrep_recipe"](mirror)
