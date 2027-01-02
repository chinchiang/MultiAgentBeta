"""Offline checks for external image identity and tool SBOM reconciliation."""
from datetime import UTC, datetime
import json
import re
from pathlib import Path
import runpy

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXTERNAL = runpy.run_path(str(ROOT / "scripts/external-audit.py"))
AUDIT = EXTERNAL["audit"]


def test_external_index_and_manifest_bind_linux_image_to_runtime():
    lock = AUDIT["read"](ROOT / "deploy/external-images.lock.json")
    assert set(lock) == {"semgrep", "zap"}
    for row in lock.values():
        for file in ("scripts/provision-runtime.py", ".github/workflows/integration.yml"):
            assert row["reference"] in (ROOT / file).read_text(encoding="utf-8")
        assert set(row["platforms"]) == {"amd64", "arm64"}
    image = "sha256:" + "a" * 64
    manifest = json.dumps({"config": {"digest": image}}).encode()
    platforms = {"amd64": EXTERNAL["digest"](manifest), "arm64": "sha256:" + "b" * 64}
    raw = json.dumps({"manifests": [{"digest": v, "platform": {"os": "linux", "architecture": k}}
                                    for k, v in platforms.items()]}).encode()
    row = {"reference": "semgrep/semgrep@" + EXTERNAL["digest"](raw), "platforms": platforms}
    child = EXTERNAL["verify_index"]("semgrep", row, raw, "amd64")
    info = {"Os": "linux", "Architecture": "amd64", "Id": image}
    assert EXTERNAL["verify_image"](child, manifest, info, "amd64") == image
    with pytest.raises(ValueError, match="drift"):
        EXTERNAL["verify_index"]("semgrep", row, raw + b" ", "amd64")
    with pytest.raises(ValueError, match="platform"):
        EXTERNAL["verify_image"](child, manifest, info, "arm64")
    with pytest.raises(ValueError, match="config"):
        EXTERNAL["verify_image"](child, manifest, dict(info, Id="other"), "amd64")


def test_external_high_is_blocked_and_missing_language_evidence_fails_closed():
    image = "sha256:" + "a" * 64
    db = {"UpdatedAt": datetime.now(UTC).isoformat()}
    bill = {"metadata": {"component": {"properties": [{"name": "aquasecurity:trivy:ImageID", "value": image}]}},
            "components": [{"purl": "pkg:apk/alpine/example@1"}, {"purl": "pkg:pypi/semgrep@1.190.0"}]}
    scan = {"Metadata": {"ImageID": image}, "Results": [{"Class": "os-pkgs", "Target": "linux",
            "Vulnerabilities": [{"VulnerabilityID": "test", "Severity": "HIGH", "PkgName": "example",
                                 "InstalledVersion": "1"}]}, {"Class": "lang-pkgs", "Type": "python-pkg"}]}
    result = EXTERNAL["external_report"]("semgrep", image, bill, scan, db)
    assert result["blocked"] and result["regressions"][0]["id"] == "test"
    with pytest.raises(ValueError, match="application"):
        EXTERNAL["external_report"]("zap", image, bill, scan, db)


def test_extra_packages_require_exact_paths_and_license():
    lock = AUDIT["read"](ROOT / "deploy/tool-extras.lock.json")
    role = "tools-node"
    pins = [p for p, row in lock.items() if row["role"] == role]
    bill = {"components": [{"purl": pin, "licenses": [{"license": {"id": lock[pin]["license"]}}],
                            "properties": [{"name": "aquasecurity:trivy:FilePath", "value": lock[pin]["path"]}]}
                           for pin in pins]}
    check = AUDIT["tool_origins"]
    assert set(check(role, bill, pins, lock)["additional"]) == set(pins)
    with pytest.raises(ValueError, match="difference"):
        check(role, bill, pins + ["pkg:npm/unexpected@1"], lock)
    bill["components"][0]["properties"][0]["value"] = "/different"
    with pytest.raises(ValueError, match="origin"):
        check(role, bill, pins, lock)


def test_initial_critical_inventory_tracks_all_ids_without_waivers():
    import csv
    with (ROOT / "docs/phase-2-6-7-critical.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 69 and len({row["advisory"] for row in rows}) == 29
    assert all(row["architectures"] == "amd64|arm64" for row in rows)
    previous = {r["advisory"] for r in rows if r["role"] == "semgrep"}
    assert len(previous) == 7
    first, second, *rest = sorted(previous)
    hits = [{"VulnerabilityID": key, "PkgName": "component", "InstalledVersion": "2", "Severity": severity}
            for key, severity in [(first, "HIGH"), (second, "CRITICAL"), (second, "LOW"), ("new", "CRITICAL")]]
    changes = EXTERNAL["critical_changes"]("semgrep", {"Results": [{"Vulnerabilities": hits}]})
    assert changes["still_critical"] == [second]
    assert changes["other_severity"] == [first]
    assert changes["not_detected"] == rest
    assert changes["new_critical"] == ["new"]
    assert len(changes["matches"][second]) == 2


def test_derived_images_require_the_locked_origin_and_native_dependencies():
    lock = AUDIT["read"](ROOT / "deploy/external-images.lock.json")
    for role, row in lock.items():
        recipe = (ROOT / f"deploy/external/Dockerfile.{role}").read_text(encoding="utf-8")
        assert f'FROM {row["reference"]} AS upstream' in recipe.splitlines()
        assert f'LABEL org.opencontainers.image.base.name="{row["reference"]}"' in recipe
        with pytest.raises(ValueError):
            EXTERNAL["verify_runtime"](role, {"components": []})
    semgrep = (ROOT / "deploy/external/Dockerfile.semgrep").read_text(encoding="utf-8")
    assert semgrep.count("ADD --checksum=sha256:") == 4
    assert "apk verify" in semgrep and "--allow-untrusted" not in semgrep
    zap = (ROOT / "deploy/external/Dockerfile.zap").read_text(encoding="utf-8")
    assert "FROM scratch" in zap and "webdriver" not in zap
    assert "snapshot=" + AUDIT["read"](ROOT / "deploy/debian-packages.lock.json")["snapshot"] in zap
    assert "FROM public.ecr.aws/docker/library/python@" + AUDIT["read"](ROOT / "deploy/base-images.lock.json")["python"]["index"] in zap


def test_publisher_check_binds_both_indices_and_rejects_missing_proof(monkeypatch):
    import subprocess
    import yaml

    policy = runpy.run_path(str(ROOT / "scripts/verify-publishers.py"))
    lock = AUDIT["read"](ROOT / "deploy/external-images.lock.json")
    calls = []

    def missing(command, *, check, timeout):
        assert check and timeout > 0
        calls.append(command)
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(ValueError, match="semgrep, zap"):
        policy["verify"](lock)
    assert len(calls) == 4
    assert calls[1::2] == [command + ["--bundle-from-oci"] for command in calls[::2]]
    for role, command in zip(("semgrep", "zap"), calls[::2], strict=True):
        assert command[:3] == ["gh", "attestation", "verify"]
        assert command[3].endswith(lock[role]["reference"])
        assert command[command.index("--repo") + 1] == command[command.index("--signer-repo") + 1] == policy["SOURCES"][role][1]
        assert command[-1] == "https://slsa.dev/provenance/v1"
    attempts = []

    def alternate(command, **kwargs):
        attempts.append(command)
        if command == calls[0]:
            raise subprocess.TimeoutExpired(command, 120)

    monkeypatch.setattr(subprocess, "run", alternate)
    policy["verify"](lock)
    assert attempts == calls[:3]
    with pytest.raises(ValueError, match="Invalid index"):
        policy["verify"](dict(lock, semgrep={"reference": "semgrep/semgrep:latest"}))
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    assert "protections" in workflow["jobs"]["build"]["needs"]
    step, = [s for s in workflow["jobs"]["protections"]["steps"] if s.get("run") == "python3 scripts/verify-publishers.py"]
    assert not step.get("continue-on-error") and not step.get("if")


def test_exposure_retains_runtime_only_and_severity_changes():
    item = {"id": "example", "package": "pkg", "version": "1", "severity": "HIGH"}
    source = {"regressions": [item, dict(item, id="shared")]}
    runtime = {"regressions": [dict(item, severity="CRITICAL"), dict(item, id="shared")], "database_updated": "now"}
    result = EXTERNAL["compare_findings"](source, runtime)
    assert result["both"] == [("shared", "pkg", "1", "HIGH")]
    assert result["upstream_only"] == [("example", "pkg", "1", "HIGH")]
    assert result["runtime_only"] == [("example", "pkg", "1", "CRITICAL")]


def test_risk_register_retains_paths_and_flags_cross_version_matches():
    item = dict(id="example", package="lib", version="1", severity="HIGH", target="a")
    source = dict(role="zap", database_updated="today", image="before",
                  regressions=[item, dict(item, target="b"), dict(item, package="removed")])
    runtime = dict(source, architecture="arm64", image="after", scanner="pinned",
                   regressions=[dict(item, version="2")])
    bill = {"components": [{"name": "lib", "version": "2"}]}
    register = EXTERNAL["risk_register"](source, runtime, bill)
    assert register["status"] == "under_investigation"
    assert register["owner"] and register["review_by_utc"] and register["invalidate_on"]
    first, duplicate, absent, current = register["records"]
    assert first["review"] == "version_changed" and first["runtime_match"]
    assert duplicate["target"] == "b" and duplicate["evidence"] == "upstream/summary.json#/regressions/1"
    assert absent["review"] == "name_absent_from_runtime_bill" and not absent["runtime_match"]
    assert current["scope"] == "runtime_only" and current["review"] == "trace_runtime_calls"
    with pytest.raises(ValueError, match="Inconsistent"):
        EXTERNAL["risk_register"](source, dict(runtime, database_updated="tomorrow"), bill)


def test_candidate_inventory_retains_duplicates_paths_and_hashes():
    inventory = runpy.run_path(str(ROOT / "scripts/rebuild-candidate.py"))["inventory"]
    item = dict(type="library", name="fixture", version="1", purl="pkg:pypi/fixture@1",
                properties=[{"name": "aquasecurity:trivy:FilePath", "value": "/a"}])
    one = inventory({"components": [item]})
    assert one == inventory({"serialNumber": "other", "components": [item]})
    assert one != inventory({"components": [item, item]})
    assert one != inventory({"components": [dict(item, properties=[])]})
    assert one != inventory({"components": [dict(item, hashes=[dict(alg="SHA-256", content="abc")])]})
    with pytest.raises(ValueError, match="Empty"):
        inventory({"components": []})


def test_tools_candidates_only_select_known_pins_and_exclude_image_libraries():
    folder = ROOT / "deploy/rebuild"
    select = runpy.run_path(str(folder / "select_lock.py"))["select"]
    lock = re.sub(r"\\\n\s*", " ", (ROOT / "deploy/worker/locks/python-requirements.txt").read_text())
    for name in ("pyrit", "schemathesis"):
        names = (folder / (name + ".list")).read_text().splitlines()
        pins = select(lock, names).splitlines()
        assert name in names and all("--hash=sha256:" in pin for pin in pins)
        assert set(names) & {"pyrit", "schemathesis", "reportlab", "pillow"} == (
            {"pyrit"} if name == "pyrit" else {"schemathesis"})
    for invalid in ([], ["unknown"], ["pyrit", "pyrit"]):
        with pytest.raises(ValueError):
            select(lock, invalid)


def test_local_wheel_preserves_code_and_embedded_component_evidence(tmp_path):
    import hashlib
    import zipfile
    repack = runpy.run_path(str(ROOT / "deploy/rebuild/repack.py"))["repack"]
    src = tmp_path / "input"
    src.mkdir()
    wheel = src / "base2048-0.1.3+vibeaudit.1-test.whl"
    sbom = "base2048.dist-info/sboms/base2048.cyclonedx.json"
    outputs = []
    for serial in ("a", "b"):
        target = tmp_path / serial
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr("base2048/module.so", b"binary")
            archive.writestr("base2048.dist-info/RECORD", "")
            archive.writestr(sbom, json.dumps(dict(bomFormat="CycloneDX", serialNumber=serial,
                                                  metadata=dict(timestamp=serial, component=dict(name="base2048")),
                                                  dependencies=[{"ref": "kept"}])))
        (src / "requirements.txt").write_text(f"{wheel} --hash=sha256:{hashlib.sha256(wheel.read_bytes()).hexdigest()}")
        repack(src, target)
        outputs.append((target / wheel.name).read_bytes())
        with zipfile.ZipFile(target / wheel.name) as archive:
            assert archive.read("base2048/module.so") == b"binary"
            assert json.loads(archive.read(sbom))["dependencies"] == [{"ref": "kept"}]
    assert outputs[0] == outputs[1]
    wheel.write_bytes(b"changed")
    with pytest.raises(ValueError, match="changed"):
        repack(src, tmp_path / "other")


def test_native_scanner_and_offline_projections_have_no_network_steps():
    candidate = runpy.run_path(str(ROOT / "scripts/rebuild-candidate.py"))
    for role, (recipe, _, _) in candidate["STAGES"].items():
        source = (ROOT / f"deploy/rebuild/Dockerfile.{recipe}").read_text()
        offline = candidate["offline_recipe"](role, source)
        assert [line for line in offline.splitlines() if line.startswith("FROM ")] == [
            f"FROM localinput AS {candidate['STAGES'][role][2]}", "FROM scratch"]
        assert "RUN --network=none" in offline
        with pytest.raises(ValueError, match="Network input"):
            candidate["offline_recipe"](role, source.replace("RUN --network=none", "RUN"))
    lock = (ROOT / "deploy/rebuild/semgrep.txt").read_text().splitlines()
    assert len(lock) == 1 and lock[0].startswith("semgrep==") and lock[0].count("--hash=sha256:") == 2


def test_cross_host_requires_distinct_boot_and_identical_images(tmp_path):
    compare = runpy.run_path(str(ROOT / "scripts/compare-candidate.py"))["compare"]
    runner = "ubuntu-24.04-arm"
    identity = dict(manifest="image", config="config", layers=["layer"], components=1, inventory="bill")
    for replica in ("a", "b"):
        folder = tmp_path / f"candidate-zap-{runner}-{replica}"
        folder.mkdir()
        (folder / "host.json").write_text(json.dumps(dict(role="zap", arch="arm64", boot="one")))
        for name in ("first", "second"):
            (folder / name).mkdir()
            (folder / name / "identity.json").write_text(json.dumps(identity))
    with pytest.raises(ValueError, match="Same kernel"):
        compare(tmp_path, "zap", runner)
    (folder / "host.json").write_text(json.dumps(dict(role="zap", arch="arm64", boot="two")))
    assert compare(tmp_path, "zap", runner)["inventory"] == "bill"
    (folder / "second/identity.json").write_text(json.dumps(dict(identity, inventory="changed")))
    with pytest.raises(ValueError, match="mismatch"):
        compare(tmp_path, "zap", runner)


def test_zap_catalog_rejects_unpinned_metadata(tmp_path):
    verify = runpy.run_path(str(ROOT / "deploy/rebuild/verify_zap.py"))["verify_catalog"]
    (tmp_path / "catalog.xml").write_text("<ZAP/>")
    with pytest.raises(ValueError, match="catalog"):
        verify(tmp_path)


def test_deferred_sqlite_patch_checks_input_and_stays_in_schemathesis():
    patch = runpy.run_path(str(ROOT / "deploy/rebuild/defer_sqlite.py"))
    for name in patch["ORIGINAL"]:
        with pytest.raises(ValueError, match="Review new upstream"):
            patch["defer"](name, b"import sqlite3\n")
    recipe = (ROOT / "deploy/rebuild/Dockerfile.tools").read_text()
    schema = recipe.split("FROM schema-input AS schema-build")[1].split("FROM python-deps AS pyrit-input")[0]
    assert "RUN --network=none python3 -I /defer_sqlite.py" in schema
    assert "defer_sqlite" not in recipe.split("FROM python-deps AS pyrit-input")[1]


def test_semgrep_comparison_detects_rule_prefix_and_empty_results(monkeypatch):
    module = runpy.run_path(str(ROOT / "scripts/semgrep-equivalence.py"))
    report = dict(version="1.190.0", paths={"scanned": ["x"]}, errors=[], results=[
        dict(check_id="inputs.rule", path="x", start=dict(line=1, col=1), end=dict(line=1, col=3),
             extra=dict(severity="WARNING", message="fixture"))])
    before = module["contract"](report, 0)
    report["results"][0]["check_id"] = "other.rule"
    assert before != module["contract"](report, 0)
    compare = module["compare"]
    monkeypatch.setitem(compare.__globals__, "scan", lambda *_: dict(
        version="1.190.0", code=0, scanned=["a", "b"], findings=[]))
    with pytest.raises(ValueError, match="mixed"):
        compare("legacy", "core")


def test_offline_zap_compiles_source_after_input_verification():
    recipe = (ROOT / "deploy/rebuild/Dockerfile.zap").read_text()
    source = runpy.run_path(str(ROOT / "deploy/rebuild/build_zap.py"))
    assert "sha256:" + source["SOURCE"] + " https://codeload.github.com/zaproxy/zaproxy/tar.gz/" + source["REVISION"] in recipe
    assert recipe.index("/builder/zap_runtime.py") < recipe.index("openjdk-21-jdk")
    offline = runpy.run_path(str(ROOT / "scripts/rebuild-candidate.py"))["offline_recipe"]("zap", recipe)
    assert offline.index("/verify_zap.py") < offline.index("/build_zap.py") < offline.index("FROM scratch")
    assert "/zap/build.json" in offline


def test_zap_publisher_rejects_unsigned_and_substituted_commits(monkeypatch):
    import subprocess

    policy = runpy.run_path(str(ROOT / "scripts/verify-publishers.py"))
    state = {"verified": True, "reason": "valid"}
    revision = None

    def lookup(command, timeout):
        assert command[:2] == ["gh", "api"] and timeout > 0
        if "/releases/tags/" in command[-1]:
            tag = command[-1].split("/")[-1]
            pins = runpy.run_path(str(ROOT / "deploy/rebuild/build_zap.py"))["HISTORICAL"]
            return json.dumps({"tag_name": tag, "assets": [{"name": name, "digest": "sha256:" + value}
                                                            for name, (_, value) in pins.items()]})
        return json.dumps({"sha": revision or command[-1].split("/")[-1], "commit": {"verification": state}})

    monkeypatch.setattr(subprocess, "check_output", lookup)
    policy["verify_zap"]()
    state["verified"] = False
    with pytest.raises(ValueError, match="Unverified"):
        policy["verify_zap"]()
    state["verified"] = True
    revision = "0" * 40
    with pytest.raises(ValueError, match="Unverified"):
        policy["verify_zap"]()


def test_sqlite_runtime_and_rebuild_share_the_reviewed_recipe():
    build = (ROOT / "deploy/rebuild/Dockerfile.sqlite").read_text().split("\n", 1)[1].split("FROM scratch")[0]
    assert "ADD --checksum=sha256:" in build and "RUN --network=none" in build
    for path in ("deploy/worker/Dockerfile.tools.locked", "deploy/rebuild/Dockerfile.tools"):
        recipe = (ROOT / path).read_text()
        assert recipe.count(build) == 1
        assert "ENABLE_FTS5" not in recipe and "ENABLE_SESSION" not in recipe
        assert "COPY --from=base2048 /sqlite-out/libsqlite3.so.0 /native/libsqlite3.so.0" in recipe
    for pin in ("pkg:pypi/pillow@13.0.0", "pkg:pypi/reportlab@5.0.1", "pkg:deb/debian/libsqlite3-0@old"):
        with pytest.raises(ValueError, match="Unexpected"):
            AUDIT["required_packages"]("tools", {pin}, [{"Class": "lang-pkgs", "Type": "python-pkg"}])


def test_native_receipts_reject_wrong_role_architecture_or_subject():
    identity = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))["identity"]
    image = "sha256:" + "a" * 64
    summary = dict(image=image, role="worker", architecture="arm64")
    prop = dict(name="aquasecurity:trivy:ImageID", value=image)
    bill = {"metadata": {"component": {"properties": [prop]}}, "components": [{"name": "libc6"}]}
    scan = {"Metadata": {"ImageID": image}}
    assert identity(summary, bill, scan, "worker", "arm64") == image
    for bad in (dict(summary, role="tools"), dict(summary, architecture="amd64"), dict(summary, image="latest")):
        with pytest.raises(ValueError):
            identity(bad, bill, scan, "worker", "arm64")
    prop["value"] = "sha256:" + "b" * 64
    with pytest.raises(ValueError):
        identity(summary, bill, scan, "worker", "arm64")


def sqlite_feed(tracker, describe="SQLite FTS3 FTS5"):
    """Debian tracker data listing every watched SQLite advisory as open against 3.55.0-1; describe is a text or id -> text."""
    text = describe if callable(describe) else (lambda _: describe)
    return {"sqlite3": {i: {"description": text(i), "releases": {
        "sid": {"repositories": {"sid": "3.55.0-1"}, "status": "open"}}} for i in tracker["SQLITE_WATCH"]}}


def reviewed_or(tracker, default="SQLite FTS3 FTS5"):
    """The description each set-aside advisory was reviewed with, else default."""
    return lambda i: {**tracker["RTREE"], **tracker["SHADOW"]}.get(i, default)


def test_sqlite_monitor_rejects_feed_loss_and_flags_new_or_changed_advisories():
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    check = tracker["sqlite_status"]
    data = sqlite_feed(tracker, reviewed_or(tracker))
    assert len(check(data)) == 15 and not any(row["review"] for row in check(data))
    item = next(iter(data["sqlite3"].values()))
    data["sqlite3"]["CVE-NEW"] = item
    assert any(row["review"] for row in check(data))
    del data["sqlite3"]["CVE-NEW"]
    item["releases"]["sid"]["status"] = "resolved"
    assert any(row["review"] for row in check(data))
    item["releases"]["sid"]["repositories"]["sid"] = "3.56.0-1"
    with pytest.raises(ValueError, match="changed"):
        check(data)
    with pytest.raises(ValueError, match="Incomplete"):
        check({"sqlite3": {}})


def test_an_fts3_advisory_is_watched_only_while_its_description_names_fts3_or_fts4():
    # CVE-2026-162307 is a heap overflow in SQLite's FTS3/FTS4 extension through 3.55.0. The self-built 3.55.0 has
    # neither SQLITE_ENABLE_FTS3 nor SQLITE_ENABLE_FTS4, and a build with the same flags answers "no such module: fts4".
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    data = sqlite_feed(tracker, "SQLite FTS5")
    data["sqlite3"]["CVE-2026-162307"]["description"] = "SQLite through 3.55.0 built with FTS3 or FTS4 contains a heap overflow"
    [row] = [r for r in tracker["sqlite_status"](data) if r["advisory"] == "CVE-2026-162307"]
    assert (row["scope"], row["review"]) == ("verify absence of FTS3 and FTS4", False)
    # Described as something else, the reason it was set aside no longer holds.
    data["sqlite3"]["CVE-2026-162307"]["description"] = "SQLite through 3.55.0 contains a heap overflow"
    [row] = [r for r in tracker["sqlite_status"](data) if r["advisory"] == "CVE-2026-162307"]
    assert row["review"] is True


def test_an_rtree_advisory_is_set_aside_only_while_its_description_is_the_one_reviewed():
    # CVE-2026-162305 is in SQLite's R-Tree extension through 3.55.0. The self-built 3.55.0 is compiled without
    # SQLITE_ENABLE_RTREE (per #330), and the probe requires "no such module: rtree", so it is set aside.
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    data = sqlite_feed(tracker, "SQLite FTS5")
    # The tracker's description when it was reviewed (2027-01-02).
    reviewed = ("SQLite through 3.55.0 built with the R-Tree extension contains an out-of-bounds read vulnerability in "
                "rtreeUpdate() that allows attackers to read past the xUpdate argument array by hiding auxiliary columns. "
                "Attackers can use comments and newlines in CREATE VIRTUAL TABLE rtree statements or supply crafted "
                "databases to pass attacker-influenced pointers to sqlite3_bind_value(), crashing the process or reading "
                "unrelated memory.")
    data["sqlite3"]["CVE-2026-162305"]["description"] = reviewed
    [row] = [r for r in tracker["sqlite_status"](data) if r["advisory"] == "CVE-2026-162305"]
    assert (row["scope"], row["review"]) == ("verify absence of R-Tree", False)
    # Any other description, even one that still names R-Tree, asks for the review again: it may reach further.
    for changed in ("SQLite through 3.55.0 has an out-of-bounds read", reviewed + " The JSON extension is affected too."):
        data["sqlite3"]["CVE-2026-162305"]["description"] = changed
        [row] = [r for r in tracker["sqlite_status"](data) if r["advisory"] == "CVE-2026-162305"]
        assert row["review"] is True


def test_the_shadow_table_advisory_is_set_aside_only_while_its_description_is_the_one_reviewed():
    # CVE-2026-162672 overwrites the shadow tables of FTS4, FTS5 or R-Tree through a trigger despite
    # SQLITE_DBCONFIG_DEFENSIVE. With none of the three compiled in (per #330), no such shadow table can exist.
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    data = sqlite_feed(tracker, "SQLite FTS5 R-Tree")
    # The tracker's description when it was reviewed (2027-01-02).
    reviewed = ("SQLite through 3.55.0 contains a protection mechanism failure in tabIsReadOnly() that allows attackers "
                "to bypass SQLITE_DBCONFIG_DEFENSIVE by writing to virtual table shadow tables through triggers. Attackers "
                "able to create tables, triggers and enable foreign keys can fire a trigger from a virtual table's foreign "
                "key cascade to overwrite FTS4, FTS5 or R-Tree shadow table contents.")
    data["sqlite3"]["CVE-2026-162672"]["description"] = reviewed
    [row] = [r for r in tracker["sqlite_status"](data) if r["advisory"] == "CVE-2026-162672"]
    assert (row["scope"], row["review"]) == ("verify absence of R-Tree, FTS4 and FTS5", False)
    # Any other description asks for the review again, one that widens the list of shadow tables included.
    for changed in (reviewed.replace("R-Tree shadow table contents.",
                                     "R-Tree shadow table contents, or those of any other virtual table."),
                    "SQLite through 3.55.0 allows a trigger to overwrite virtual table contents"):
        data["sqlite3"]["CVE-2026-162672"]["description"] = changed
        [row] = [r for r in tracker["sqlite_status"](data) if r["advisory"] == "CVE-2026-162672"]
        assert row["review"] is True


def test_the_json_advisory_is_watched_as_a_reviewed_exposure():
    # The self-built 3.55.0 has the built-in JSON table-valued functions, so CVE-2026-162312 does reach it; it needs
    # SQL or a database file an attacker chose, and the tools image opens only databases its tools create, with SQL they
    # write. CVE-2026-162306 is one more FTS5 flaw. (CVE-2026-162305, in R-Tree, is set aside per #330.)
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    assert "CVE-2026-162306" in tracker["FTS5"]
    data = sqlite_feed(tracker)
    rows = {row["advisory"]: row for row in tracker["sqlite_status"](data)}
    assert "CVE-2026-162305" not in tracker["REVIEWED"]
    assert (rows["CVE-2026-162312"]["scope"], rows["CVE-2026-162312"]["review"]) == (
        "JSON table-valued functions are built in: trusted databases and tool-written SQL only", False)


def test_the_generated_column_advisory_is_watched_as_a_reviewed_exposure():
    # CVE-2026-162442 recurses without bound through chained VIRTUAL generated columns, a core feature the self-built
    # 3.55.0 keeps; it needs a database file or SQL an attacker chose, as CVE-2026-162312 does. (CVE-2026-162672, in
    # R-Tree shadow tables, is set aside per #330.)
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    data = sqlite_feed(tracker)
    rows = {row["advisory"]: row for row in tracker["sqlite_status"](data)}
    assert (rows["CVE-2026-162442"]["scope"], rows["CVE-2026-162442"]["review"]) == (
        "Generated columns are built in: trusted databases and tool-written SQL only", False)
    assert "CVE-2026-162672" not in tracker["REVIEWED"]


def test_the_runtime_lock_lists_every_watched_sqlite_advisory_as_the_monitor_reports_it():
    # CVE-2026-161338 and CVE-2026-161339 are FTS5 use-after-frees in SQLite through 3.55.0; the self-built 3.55.0 is
    # compiled without SQLITE_ENABLE_FTS5, so they are watched as the earlier FTS5 advisories are. CVE-2026-162306 is
    # one more FTS5 flaw, and CVE-2026-162307 is in FTS3/FTS4 (also not compiled in). CVE-2026-162305 (R-Tree) and
    # CVE-2026-162672 (R-Tree shadow tables) are set aside while their descriptions are the ones reviewed, R-Tree left
    # out per #330. CVE-2026-162312 (JSON table-valued functions) and CVE-2026-162442 (generated columns) reach the
    # build and are watched as reviewed exposures.
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    assert {"CVE-2026-161338", "CVE-2026-161339"} <= tracker["FTS5"]
    data = sqlite_feed(tracker, lambda i: "SQLite FTS5" if i in tracker["FTS5"] else "SQLite FTS3" if i in tracker["FTS3"]
                       else reviewed_or(tracker, "SQLite")(i))
    rows = tracker["sqlite_status"](data)
    locked = [row for row in json.loads((ROOT / "deploy/runtime-components.lock.json").read_bytes())["native_advisories"]
              if row["source"] == "sqlite3"]
    assert sorted(rows, key=lambda row: row["advisory"]) == sorted(locked, key=lambda row: row["advisory"])
    assert not any(row["review"] for row in rows)


def test_text_build_rejects_unreviewed_wheel_and_has_no_media_pins():
    profile = runpy.run_path(str(ROOT / "deploy/worker/text_pyrit.py"))
    with pytest.raises(ValueError, match="Unreviewed"):
        profile["project"](b"changed")
    for path in (ROOT / "deploy/worker/locks").glob("python*.txt"):
        assert not {"pillow", "reportlab"} & {line.split("==")[0].lower() for line in path.read_text().splitlines()}
    for path in ("deploy/worker/Dockerfile.tools.locked", "deploy/rebuild/Dockerfile.tools"):
        assert "python3 -I /text_pyrit.py && pip check" in (ROOT / path).read_text()


def test_glibc_is_a_separate_unprivileged_trial_with_per_architecture_hashes():
    recipe = (ROOT / "deploy/rebuild/Dockerfile.glibc").read_text()
    assert recipe.index("USER _apt") < recipe.index("download libc6=") < recipe.index("RUN --network=none")
    assert recipe.index("sha256sum --strict -c -") < recipe.index("dpkg-deb -x")
    pins = dict(re.findall(r"(amd64|arm64)\) digest=([0-9a-f]{64}) ;;", recipe))
    assert set(pins) == {"amd64", "arm64"} and len(set(pins.values())) == 2
    for path in ("deploy/worker/Dockerfile.tools.locked", "deploy/rebuild/Dockerfile.tools"):
        assert "Suites: sid" not in (ROOT / path).read_text()


def test_glibc_fixed_match_is_unique_and_bound_to_scan():
    probe = runpy.run_path(str(ROOT / "scripts/glibc-proof.py"))
    proof = dict(image="image", architecture="amd64")
    hit = dict(VulnerabilityID=probe["ADVISORY"], PkgName="libc6", InstalledVersion="2.44-7",
               DataSource={"ID": "debian"}, Status="affected", Severity="HIGH",
               PkgIdentifier={"PURL": "pkg:deb/debian/libc6@2.44-7?arch=amd64&distro=debian-13.8"})
    row = dict(Class="os-pkgs", Type="debian", Vulnerabilities=[hit])
    scan = dict(Metadata=dict(ImageID="image", OS=dict(Family="debian", Name="13.8")), Results=[row])
    match = probe["fixed_match"]
    assert match(scan, proof) == (probe["ADVISORY"], "libc6", "2.44-7", "HIGH")
    with pytest.raises(ValueError):
        match(scan, dict(proof, image="other"))
    assert match(scan, dict(proof, architecture="arm64")) is None
    for override in (dict(Severity="CRITICAL"), dict(InstalledVersion="2.41"), dict(FixedVersion="2.45"),
                     dict(Status="unknown"), dict(DataSource={}), dict(PkgIdentifier={})):
        row["Vulnerabilities"] = [dict(hit, **override)]
        assert match(scan, proof) is None
    row["Vulnerabilities"] = [hit, hit]
    assert match(scan, proof) is None


def test_glibc_package_projection_and_tracker_must_match():
    probe = runpy.run_path(str(ROOT / "scripts/glibc-proof.py"))
    package = probe["PACKAGE"]
    files = {"/lib/libc.so.6": "a", "/lib/ld-linux-x86-64.so.2": "b"}
    receipt = dict(architecture="amd64", version="2.44-7", files=files, mapped=list(files),
                   package_sha256=package["DIGESTS"]["amd64"], source=package["ARCHIVE"] + "libc6_2.44-7_amd64.deb")
    expected = {Path(p).name: v for p, v in files.items()}
    check = probe["validate_projection"]
    check(receipt, "amd64", expected, files)
    for override in (dict(mapped=[]), dict(package_sha256="bad"), dict(architecture="arm64")):
        with pytest.raises(ValueError):
            check(dict(receipt, **override), "amd64", expected, files)
    with pytest.raises(ValueError):
        check(receipt, "amd64", expected, {})
    sid = dict(status="resolved", fixed_version="2.43-10", repositories=dict(sid="2.44-7"))
    probe["validate_tracker"]({"releases": {"sid": sid}})
    for stale in ("2.44-6", "2.44-8"):
        with pytest.raises(ValueError, match=stale):
            probe["validate_tracker"]({"releases": {"sid": dict(sid, repositories={"sid": stale})}})
    with pytest.raises(ValueError):
        probe["validate_tracker"]({"releases": {"sid": dict(sid, status="open")}})


def test_stable_glibc_change_demands_review_even_before_status_update():
    report = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))["report"]
    cve = "CVE-2026-146838"
    versions = {"trixie": "2.41-12+deb13u5", "trixie-security": "2.41-12+deb13u6"}
    release = {"status": "open", "repositories": versions}
    data = {"glibc": {cve: {"releases": {"trixie": release}}}}
    assert not report(data, {cve: "glibc"})[0]["review"]
    for new in ({"status": "resolved"}, {"fixed_version": "new"}, {"repositories": {}},
                {"repositories": dict(versions, trixie="new")}):
        data["glibc"][cve]["releases"]["trixie"] = dict(release, **new)
        assert report(data, {cve: "glibc"})[0]["review"]


def test_core_rejects_unknown_modified_removed_or_reintroduced_files(tmp_path):
    wheel = tmp_path / "untrusted.whl"
    wheel.write_bytes(b"invalid")
    with pytest.raises(ValueError, match="Unpinned"):
        EXTERNAL["wheel_inventory"](wheel)
    expected = {"semgrep-core": "a", "libs/libcurl.so.4": "b"}
    EXTERNAL["check_core"](expected, expected)
    for actual in ({"semgrep-core": "a"}, dict(expected, other="c"),
                   dict(expected, **{"libs/libcurl.so.4": "c"})):
        with pytest.raises(ValueError):
            EXTERNAL["check_core"](expected, actual)
    for name in ("libm.so.6", "libresolv.so.2", "libgcc_s.so.1"):
        files = dict(expected, **{"libs/" + name: "bad"})
        with pytest.raises(ValueError):
            EXTERNAL["check_core"](files, files)


def test_release_receipt_binds_raw_files_and_source(tmp_path, monkeypatch):
    verifier = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))
    revision = "a" * 40
    monkeypatch.setenv("GITHUB_SHA", revision)
    summary = dict(role="tools", architecture="arm64", image="sha256:" + "b" * 64, scanner=AUDIT["TRIVY"])
    for name in ("inventory.cdx.json", "vulnerabilities.json", "glibc.json", "sqlite.json", "measured.cdx.json", "declared.cdx.json", "origins.json"):
        (tmp_path / name).write_bytes(b"{}")
    AUDIT["write_runtime_summary"](tmp_path, summary)
    receipt = json.loads((tmp_path / "summary.json").read_bytes())
    check = verifier["verify_receipt"]
    check(tmp_path, receipt, revision)
    with pytest.raises(ValueError):
        check(tmp_path, receipt, "b" * 40)
    for key in ("schema", "manifest_sha256", "scanner"):
        with pytest.raises(ValueError):
            check(tmp_path, dict(receipt, **{key: "other"}), revision)
    for name in ("inventory.cdx.json", "vulnerabilities.json", "glibc.json", "sqlite.json", "measured.cdx.json", "declared.cdx.json", "origins.json"):
        (tmp_path / name).write_bytes(b"changed")
        with pytest.raises(ValueError):
            check(tmp_path, receipt, revision)
        (tmp_path / name).write_bytes(b"{}")


def test_semgrep_receipt_requires_clean_osv_for_the_pinned_version(tmp_path, monkeypatch):
    check = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))["verify_receipt"]
    revision = "b" * 40
    monkeypatch.setenv("GITHUB_SHA", revision)
    summary = dict(role="semgrep", scanner=AUDIT["TRIVY"])
    for name in ("inventory.cdx.json", "vulnerabilities.json", "glibc.json", "core.json"):
        (tmp_path / name).write_bytes(b"{}")
    clean = dict(package="semgrep", version="1.190.0", advisories=[])
    for row in (clean, dict(clean, version="0"), dict(clean, advisories=[{"id": "synthetic"}])):
        (tmp_path / "osv.json").write_text(json.dumps([row]))
        AUDIT["write_runtime_summary"](tmp_path, summary)
        if row == clean:
            check(tmp_path, summary, revision)
            (tmp_path / "core.json").write_bytes(b"changed")
            with pytest.raises(ValueError):
                check(tmp_path, summary, revision)
        else:
            with pytest.raises(ValueError):
                check(tmp_path, summary, revision)


def test_native_advisories_require_complete_reviewed_coverage():
    verifier = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))
    rows = verifier["LOCK"]["native_advisories"]
    check = verifier["verify_advisories"]
    check(rows)
    for bad in (rows[:-1], rows[1:], rows + rows[:1], [rows[1], *rows[1:]]):
        with pytest.raises(ValueError):
            check(bad)
    for changes in (dict(review=True), dict(review=0), dict(status="resolved"),
                    dict(source="unknown"), dict(version="wrong")):
        with pytest.raises(ValueError):
            check([dict(rows[0], **changes), *rows[1:]])
    for index, change in [(0, dict(scope="ignore")), (-1, dict(fixed_version="new")), (-1, dict(repositories={}))]:
        altered = rows.copy()
        altered[index] = dict(rows[index], **change)
        with pytest.raises(ValueError):
            check(altered)


def test_runtime_lock_rejects_substitutions_with_identical_counts():
    import copy

    verifier = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))
    lock = verifier["LOCK"]
    tracker = dict(status="resolved", fixed_version="2.43-10", repositories={"sid": verifier["GLIBC"]["VERSION"]})
    for arch, platform in lock["platforms"].items():
        for role in ("tools", "semgrep", "zap"):
            proof = dict(platform["glibc"][role], tracker=tracker, image="test", architecture=arch)
            row = copy.deepcopy(dict(role=role, architecture=arch, image="test", glibc=proof,
                                     native=platform["sqlite"], build=lock["zap"],
                                     core=dict(platform["semgrep"], image="test"),
                                     lock_sha256=verifier["sha"](ROOT / "deploy/rebuild/semgrep.txt"),
                                     osv=[dict(package="semgrep", version="1.190.0", advisories=[])]))
            check = verifier["verify_components"]
            check(row)
            nested = next(p["nested"] for p in row["build"]["dependencies"]["plugins"].values() if p["nested"])
            targets = {"zap": [nested, row["build"]["dependencies"]["libraries"]],
                       "tools": [row["native"]], "semgrep": [row["core"]["files"]]}
            for mapping in [*targets[role], row["glibc"]["files"]]:
                key = "sha256" if role == "tools" and "sha256" in mapping else next(iter(mapping))
                original = mapping[key]
                mapping[key] = "0" * 64
                with pytest.raises(ValueError):
                    check(row)
                mapping[key] = original


def test_release_matrix_binds_architecture_commit_digest_and_unresolved_high():
    v = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))
    lock = v["LOCK"]
    revision = "a" * 40
    digest = "sha256:" + lock["zap"]["jar_sha256"]
    rows = []
    for arch, platform in lock["platforms"].items():
        for role, recipe in v["RECIPES"].items():
            image = f"sha256:{len(rows):064x}"
            tracker = dict(status="resolved", fixed_version="2.43-10", repositories={"sid": v["GLIBC"]["VERSION"]})
            proof = dict(platform["glibc"][role], tracker=tracker, image=image, architecture=arch, fixed_match=None)
            rows.append(dict(role=role, architecture=arch, image=image, recipe=recipe, glibc=proof,
                             recipe_sha256=v["sha"](ROOT / "deploy" / recipe), scanner=v["AUDIT"]["TRIVY"],
                             summary_sha256="a"*64, inventory_sha256="b"*64, scan_sha256="c"*64,
                             severity={}, blocked=False, unresolved_high=0, build=lock["zap"],
                             native=platform["sqlite"], core=dict(platform["semgrep"], image=image),
                             lock_sha256=v["sha"](ROOT / "deploy/rebuild/semgrep.txt"),
                             osv=[dict(package="semgrep", version="1.190.0", advisories=[])]))
    data = dict(commit=revision, schema=v["AUDIT"]["RECEIPT_SCHEMA"], runtimes=rows, residual=v["RISK"]["reconcile"]({}),
                manifest_sha256=v["sha"](ROOT / "source-manifest.sha256"), native_advisories=lock["native_advisories"])
    for row in rows:
        row["vex"] = v["VEX"]["document"](row, [])
    verify = v["verify_runtime"]
    verify(data, revision, digest)
    assert v["dashboard"](data).count("| amd64 |") == 8
    with pytest.raises(ValueError):
        verify(data, revision, "sha256:" + "0"*64)
    with pytest.raises(ValueError):
        verify(data, "b"*40, digest)
    for change in (dict(image=rows[1]["image"]), dict(role=rows[1]["role"]), dict(unresolved_high=1),
                   dict(severity={"HIGH": 1}), dict(severity={"CRITICAL": 1}), dict(blocked=True),
                   dict(recipe_sha256="d"*64), dict(summary_sha256="")):
        with pytest.raises(ValueError):
            verify(dict(data, runtimes=[dict(rows[0], **change), *rows[1:]]), revision, digest)


def test_the_openssl_advisories_of_2026_12_29_are_reviewed_as_trivy_reports_them():
    # OpenSSL's secadv 20261229 rates all four Low, fixed in 3.5.11; Debian has no fixed package yet. Trivy reported them
    # as UNKNOWN on every image that ships libssl3t64 3.5.10-1~deb13u1 until Ubuntu rated them Medium, with neither
    # Debian nor NVD rating them. Their status went from "affected" to "fix_deferred" once Debian postponed the fix, as
    # for the other libssl3t64 rows.
    risk = runpy.run_path("scripts/runtime-risk.py")
    rows = risk["baseline"]()
    images = "|".join(f"{role}/{arch}" for role in ("gitleaks", "osv", "schemathesis", "semgrep", "tools-node", "tools",
                                                    "worker", "zap") for arch in ("amd64", "arm64"))
    for advisory in ("CVE-2026-107495", "CVE-2026-133887", "CVE-2026-136763", "CVE-2026-72896"):
        row = rows[("debian", "libssl3t64", "3.5.10-1~deb13u1", advisory, "MEDIUM", "fix_deferred", "", "")]
        assert (row["disposition"], row["owner"], row["review_due"], row["targets"]) == (
            "conditional", "platform", "2027-01-24", images)


def test_the_glob_advisory_in_the_node_tools_image_is_reviewed_as_trivy_reports_it():
    # CVE-2026-162270 is GHSA-ph72-6qx5-m2gq, which dependency-drift.py accepts for the worker's npm lock; Trivy reads
    # the same glob 14.0.9 out of the tools-node image, so the runtime register reviews it under Trivy's key too.
    risk = runpy.run_path("scripts/runtime-risk.py")
    row = risk["baseline"]()[("node-pkg", "glob", "14.0.9", "CVE-2026-162270", "MEDIUM", "fixed", "15.0.5",
                              "opt/vibe-tools/node_modules/glob/package.json")]
    assert (row["disposition"], row["owner"], row["review_due"], row["targets"]) == (
        "conditional", "platform", "2027-01-24", "tools-node/amd64|tools-node/arm64")
    assert "includeChildMatches" in row["condition"]


def test_the_glob_ignore_advisory_in_the_node_tools_image_is_reviewed_as_trivy_reports_it():
    # CVE-2026-162268 is GHSA-w4g8-mp59-hhc3, which dependency-drift.py accepts for the worker's npm lock; Trivy rates it
    # LOW in the same glob 14.0.9 of the tools-node image, so the runtime register reviews it with the LOW deadline.
    risk = runpy.run_path("scripts/runtime-risk.py")
    row = risk["baseline"]()[("node-pkg", "glob", "14.0.9", "CVE-2026-162268", "LOW", "fixed", "15.0.14",
                              "opt/vibe-tools/node_modules/glob/package.json")]
    assert (row["disposition"], row["owner"], row["review_due"], row["targets"]) == (
        "conditional", "platform", "2027-03-25", "tools-node/amd64|tools-node/arm64")
    assert "ignore" in row["condition"]


def test_an_npm_finding_is_bound_to_its_npm_package_and_stays_in_triage():
    vex = runpy.run_path("scripts/runtime-vex.py")
    row = dict(type="node-pkg", package="glob", version="14.0.9", advisory="CVE-2026-162270",
               path="opt/vibe-tools/node_modules/glob/package.json", disposition="conditional", condition="review")
    assert vex["reference"](row, "arm64") == "pkg:npm/glob@14.0.9"
    assert vex["reference"](dict(row, package="@scope/name"), "amd64") == "pkg:npm/%40scope/name@14.0.9"
    result = vex["analysis"](row, dict(glibc=dict(paths=dict(mapped=[], executable_paths=[])), classes={}))
    assert result["state"] == "in_triage" and "opt/vibe-tools/node_modules/glob/package.json" in result["detail"]


def test_runtime_risk_baseline_preserves_severity_and_target_multiplicity():
    risk = runpy.run_path("scripts/runtime-risk.py")
    rows = risk["baseline"]()
    hits = {key: row["targets"].split("|") for key, row in rows.items()}
    report = risk["reconcile"](hits)
    assert len(rows) == 46 and len({key[3] for key in rows}) == 39
    assert [sum(len(t) for k, t in hits.items() if k[4] == level) for level in risk["LEVELS"]] == [272, 178, 48]
    assert "patched-sid: 3" in risk["summary"](report)
    key = next(iter(rows))
    for index in (1, 2, 3, 4, 5, 6, 7):
        with pytest.raises(ValueError):
            risk["reconcile"]({(*key[:index], "changed", *key[index+1:]): hits[key]})
    for target in ("unreviewed/amd64", hits[key][0]):
        with pytest.raises(ValueError):
            risk["reconcile"]({key: [*hits[key], target]})
    reduced = risk["reconcile"]({key: hits[key][:1]})
    runtime = [dict(role="semgrep", architecture="amd64", severity={"LOW": 1})]
    risk["verify"](reduced, runtime)
    with pytest.raises(ValueError):
        risk["verify"](report, runtime)
    reduced["findings"][0]["disposition"] = "patched-sid"
    with pytest.raises(ValueError):
        risk["verify"](reduced, runtime)


def test_supplemental_glibc_status_is_specific_to_sid():
    risk = runpy.run_path("scripts/runtime-risk.py")
    client = dict(status="resolved", fixed_version="3.1-10.1", repositories={"trixie": "3.1-16"})
    feed = {"commons-httpclient": {"CVE-2012-5783": {"releases": {"trixie": client}}}}
    lang = dict(status="resolved", fixed_version="2.6-10+deb13u1", repositories={"trixie": "2.6-10+deb13u1"})
    feed["libcommons-lang-java"] = {"CVE-2025-48924": {"releases": {"trixie": lang}}}
    for key in risk["baseline"]():
        if key[0] == "debian":
            source = risk["SOURCES"][key[1]]
            fixed = {"CVE-2026-145112": "2.43-10", "CVE-2026-148716": "2.43-10",
                     "CVE-2026-146837": "2.44-7"}.get(key[3])
            sid = dict(repositories={"sid": key[2]}, status="resolved" if fixed else "open",
                       fixed_version=fixed)
            feed.setdefault(source, {})[key[3]] = dict(releases=dict(sid=sid, trixie=dict(status="open")))
    risk["check_tracker"](feed)
    catopen = feed["glibc"]["CVE-2026-146837"]["releases"]["sid"]
    assert catopen["repositories"]["sid"] == "2.44-7"
    for field, value in (("repositories", {"sid": "2.44-8"}), ("fixed_version", "2.43-10"), ("status", "open")):
        original = catopen[field]
        catopen[field] = value
        with pytest.raises(ValueError, match="CVE-2026-146837"):
            risk["check_tracker"](feed)
        catopen[field] = original
    lang["status"] = "open"
    with pytest.raises(ValueError, match="Commons Lang"):
        risk["check_tracker"](feed)
    lang["status"] = "resolved"
    client["status"] = "open"
    with pytest.raises(ValueError):
        risk["check_tracker"](feed)
    client["status"] = "resolved"
    entry = feed["glibc"]["CVE-2026-145112"]["releases"]
    for suite, field, value in (("sid", "status", "open"), ("sid", "fixed_version", "2.44-7"),
                                ("trixie", "status", "resolved")):
        original = entry[suite][field]
        entry[suite][field] = value
        with pytest.raises(ValueError):
            risk["check_tracker"](feed)
        entry[suite][field] = original


def test_maven_sources_require_nested_digests_and_signature_continuity():
    check = runpy.run_path("scripts/verify-maven.py")
    lock = json.loads(check["LOCK"].read_bytes())
    deps = json.loads((ROOT / "deploy/runtime-components.lock.json").read_bytes())["zap"]["dependencies"]
    items = list(check["sources"](lock, deps))
    assert len(items) == 114 and sum(digest is None for _, digest in items) == 2
    name = "sqlite-jdbc-3.51.1.0.jar"
    for change in (dict(group="../"), dict(sha256="0"*64), dict(signature_sha256=None)):
        with pytest.raises(ValueError):
            list(check["sources"]({**lock, name: dict(lock[name], **change)}, deps))
    for pair in (items[0], items[1], next(item for item in items if item[1] is None)):
        with pytest.raises(ValueError):
            check["verify"]([pair], lambda url: b"unexpected")


def _maven_fetch(*replies):
    """verify-maven.py's fetch with Maven Central and the clock replaced: each reply is bytes, or (status, Retry-After)."""
    import email.message
    import io
    from types import SimpleNamespace
    from urllib.error import HTTPError

    fetch = runpy.run_path("scripts/verify-maven.py")["fetch"]
    replies, sleeps, urls = list(replies), [], []

    def urlopen(url, timeout):
        urls.append(url)
        reply = replies.pop(0)
        if isinstance(reply, bytes):
            return io.BytesIO(reply)
        status, retry_after = reply
        headers = email.message.Message()
        if retry_after is not None:
            headers["Retry-After"] = retry_after
        raise HTTPError(url, status, "rate limited", headers, None)

    fetch.__globals__.update(urlopen=urlopen, time=SimpleNamespace(sleep=sleeps.append))
    return fetch, sleeps, urls


def test_maven_central_rate_limit_waits_as_long_as_retry_after_asks():
    # Maven Central rate-limited the evidence job twice on 2026-12-27; 1, 2 and 4 seconds apart never outlasted it (#251).
    fetch, sleeps, _ = _maven_fetch((429, "20"), b"jar")
    assert fetch("https://repo.maven.apache.org/x.jar") == b"jar"
    assert sleeps == [20]
    # A Retry-After of an hour would outlast the job; two minutes at most, then the next try decides.
    fetch, sleeps, _ = _maven_fetch((503, "3600"), b"jar")
    assert fetch("https://repo.maven.apache.org/x.jar") == b"jar" and sleeps == [120]


def test_a_missing_maven_file_or_a_refusal_is_not_waited_on():
    from urllib.error import HTTPError
    fetch, sleeps, _ = _maven_fetch((404, None))
    assert fetch("https://repo.maven.apache.org/x.jar.asc") is None and sleeps == []
    fetch, sleeps, urls = _maven_fetch((403, "20"))
    with pytest.raises(HTTPError):
        fetch("https://repo.maven.apache.org/x.jar")
    assert sleeps == [] and len(urls) == 1


def test_a_retry_after_shorter_than_the_backoff_does_not_shorten_it():
    # A CDN may answer 429 with Retry-After: 0; taken as is, five tries would pass in an instant, as before #251.
    from urllib.error import HTTPError
    fetch, sleeps, _ = _maven_fetch(*[(429, "0")] * 5)
    with pytest.raises(HTTPError):
        fetch("https://repo.maven.apache.org/x.jar")
    assert len(sleeps) == 4 and all(wait >= base for base, wait in zip((15, 30, 60, 120), sleeps))


def test_waiting_on_maven_central_stops_after_fifteen_minutes_across_every_file():
    # The evidence job fetches 114 files in turn. Under a long rate limit each one starts its backoff over and gets
    # through after two waits, which adds up to hours, past the job's timeout; the waits share one budget instead,
    # and running out says why.
    fetch, sleeps, urls = _maven_fetch(*[(429, None), (429, None), b"jar"] * 30)
    with pytest.raises(RuntimeError, match="rate-limited"):
        for index in range(30):
            fetch(f"https://repo.maven.apache.org/{index}.jar")
    assert sum(sleeps) <= 15 * 60 and len(set(urls)) < 30


def test_maven_central_rate_limit_without_retry_after_backs_off_for_minutes_then_gives_up():
    from urllib.error import HTTPError
    fetch, sleeps, urls = _maven_fetch(*[(429, None)] * 6)
    with pytest.raises(HTTPError):
        fetch("https://repo.maven.apache.org/x.jar")
    assert len(urls) == 5
    # 15, 30, 60 and 120 seconds, each with up to a quarter more so parallel jobs do not retry in step.
    assert len(sleeps) == 4 and all(base <= wait <= base * 1.25 for base, wait in zip((15, 30, 60, 120), sleeps))


def test_offline_verification_binds_both_bundles_and_rebuilt_jar(tmp_path, monkeypatch):
    import hashlib
    import subprocess

    verify = runpy.run_path("scripts/verify-bundles.py")["verify"]
    directory = tmp_path / "release"
    directory.mkdir()
    jar = tmp_path / "zap.jar"
    jar.write_bytes(b"jar")
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    commit = "a" * 40
    base = "vibe-audit-0.2.2"
    proof = dict(commit=commit, runtimes=[dict(role="zap", architecture=arch, build=dict(jar_sha256=digest))
                                         for arch in ("amd64", "arm64")])
    (directory / (base + "-runtime.json")).write_text(json.dumps(proof))
    for suffix in (".zip", ".cdx.json", *(f"-{role}-{arch}.cdx.json"
                   for role in ("tools", "tools-python", "tools-node", "gitleaks", "osv") for arch in ("amd64", "arm64"))):
        (directory / (base + suffix)).write_bytes(b"sample")
    sums = [hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in directory.iterdir()]
    (directory / (base + ".SHA256SUMS")).write_text("\n".join(sums))
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda args, **kwargs: calls.append(args))
    args = (directory, jar, "v0.2.2", commit, "roots", "assets", "separate")
    verify(*args)
    assert len(calls) == 15
    for index, cmd in enumerate(calls):
        assert cmd[cmd.index("--bundle") + 1] == ("separate" if index == 14 else "assets")
        assert cmd[cmd.index("--custom-trusted-root") + 1] == "roots"
        assert cmd[cmd.index("--source-digest") + 1] == commit
        assert cmd[cmd.index("--source-ref") + 1] == "refs/tags/v0.2.2"
        assert "--deny-self-hosted-runners" in cmd
    jar.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="JAR"):
        verify(*args)


def test_httpclient_backport_requires_pinned_jar_and_actual_fixture_class():
    vex = runpy.run_path("scripts/runtime-vex.py")
    risk = runpy.run_path("scripts/runtime-risk.py")
    row, = [r for r in risk["baseline"]().values() if r["advisory"] == "CVE-2012-5783"]
    row["targets"] = row["targets"].split("|")
    proof = json.loads((ROOT / "deploy/runtime-components.lock.json").read_bytes())["zap"]
    log = "[class,load] org.apache.commons.httpclient.HttpState source: file:/zap/lib/commons-httpclient-3.1.jar"
    with pytest.raises(ValueError):
        EXTERNAL["loaded_jars"](log.replace("lib/commons-httpclient-3.1.jar", "zap-2.17.1.jar"))
    runtime = dict(role="zap", architecture="arm64", glibc={"paths": {}}, image="abc", inventory_sha256="a"*64,
                   build=proof, classes=EXTERNAL["loaded_jars"](log))
    doc = vex["document"](runtime, [row])
    assert doc["vulnerabilities"][0]["analysis"]["state"] == "resolved"
    vex["bind"](doc, doc)
    with pytest.raises(ValueError):
        vex["bind"](doc, {"components": []})
    for field in (proof["classpath"], proof["dependencies"]["libraries"]):
        original = field[vex["CLIENT"]]
        field[vex["CLIENT"]] = proof["httpclient"]["original"]
        with pytest.raises(ValueError):
            vex["document"](runtime, [row])
        field[vex["CLIENT"]] = original


def test_native_and_java_presence_only_never_close_the_remaining_paths():
    risk = runpy.run_path("scripts/runtime-risk.py")
    vex = runpy.run_path("scripts/runtime-vex.py")
    runtime = dict(glibc=dict(paths=dict(mapped=["/lib/libssl.so.3"], executable_paths=["/bin/sort"])), classes={})
    rows = [r for r in risk["baseline"]().values() if r["disposition"] not in {"patched-sid", "debian-backport", "parser-backport"}]
    assert len(rows) == 40
    assert all(vex["analysis"](r, runtime)["state"] == "in_triage" for r in rows)


def test_openpgp_requires_primary_and_signing_fingerprints_and_current_key():
    maven = runpy.run_path("scripts/verify-maven.py")
    signers = json.loads((ROOT / "deploy/maven-signers.lock.json").read_bytes())
    entries = json.loads(maven["LOCK"].read_bytes())
    assert maven["coverage"](entries, signers) == dict(verified=23, legacy_sha1=10, unbound=21, expired=1, missing=2)
    signer = dict(signing="A"*40, primary="B"*40, hash_algorithm=10)
    packet = f"[GNUPG:] VALIDSIG {signer['signing']} 2025-01-01 0 0 4 0 22 10 00 {signer['primary']}"
    check = maven["check_status"]
    check(packet, signer)
    for change in ("", packet.replace(" 10 ", " 2 "), packet.replace("A"*40, "F"*40),
                   packet.replace("B"*40, "F"*40), packet+"\n"+packet,
                   packet+"\n[GNUPG:] REVKEYSIG key", packet+"\n[GNUPG:] EXPKEYSIG key"):
        with pytest.raises(ValueError):
            check(change, signer)


def test_program_absence_requires_complete_merged_image_and_reopens_on_drift():
    vex = runpy.run_path("scripts/runtime-vex.py")
    risk = runpy.run_path("scripts/runtime-risk.py")
    checked = runpy.run_path("scripts/glibc-proof.py")["CHECKED"]
    inventory = dict(checked=sorted(checked), image="current", matches=[])
    runtime = dict(image="current", glibc=dict(paths=dict(executable_paths=[]), program_inventory=inventory))
    rows = [row for row in risk["baseline"]().values() if row["advisory"] in vex["PROGRAMS"]]
    assert len(rows) == 6
    for row in rows:
        cve = row["advisory"]
        if cve == "CVE-2019-1010023":
            assert vex["analysis"](row, runtime)["state"] == "in_triage"
            continue
        assert vex["analysis"](row, runtime)["state"] == "not_affected"
        for change in (dict(checked=[]), dict(image="stale"), dict(matches=["opt/busybox"]),
                       dict(matches=["tmp/" + next(iter(vex["PROGRAMS"][cve]))])):
            runtime["glibc"]["program_inventory"] = dict(inventory, **change)
            assert vex["analysis"](row, runtime)["state"] == "in_triage"
        runtime["glibc"]["program_inventory"] = inventory


def test_review_deadline_cannot_roll_forward_or_hide_a_second_architecture():
    from datetime import date

    vex = runpy.run_path("scripts/runtime-vex.py")
    report = dict(items=[dict(targets={"tools/amd64": "resolved", "tools/arm64": "in_triage"}, review_due="2027-01-24"),
                         dict(targets={"zap/amd64": "not_affected"}, review_due="2027-01-10")])
    assert vex["pending"](report, date(2027, 1, 23)) == (report["items"][:1], [])
    assert vex["pending"](report, date(2027, 1, 24))[1] == report["items"][:1]


def test_catopen_resolution_requires_the_projected_sid_version():
    risk = runpy.run_path("scripts/runtime-risk.py")
    vex = runpy.run_path("scripts/runtime-vex.py")
    row, = [r for r in risk["baseline"]().values() if r["advisory"] == "CVE-2026-146837"]
    assert row["version"] == "2.44-7"
    assert row["disposition"] == "patched-sid"
    runtime = dict(glibc=dict(paths={}, version="2.44-7"))
    assert vex["analysis"](row, runtime)["state"] == "resolved"
    runtime["glibc"]["version"] = "2.44-6"
    with pytest.raises(ValueError, match="Mismatched glibc"):
        vex["analysis"](row, runtime)


def test_dashboard_baseline_tracks_reviewed_risk_identities_and_deadlines():
    risk = runpy.run_path("scripts/runtime-risk.py")
    baseline = json.loads((ROOT / "frontend/src/governance-baseline.json").read_bytes())
    approved = {(r["advisory"], r["package"], r["version"]): r for r in risk["baseline"]().values()}
    assert len(baseline["items"]) == len(approved)
    # The UI explicitly displays the historical #231 receipt until a fresh report is loaded.
    assert baseline["commit"] == "184721973c0d1d18ffe5bdd4f7518333a7fa2779"
    for item in baseline["items"]:
        version = item["version"]
        if item["package"] == "libc6":
            assert version == "2.44-6"
            version = "2.44-7"
        row = approved.pop((item["advisory"], item["package"], version))
        assert all(row[key] == item[key] for key in ("severity", "owner", "review_due"))
        assert sorted(item["targets"]) == row["targets"].split("|")


def test_libgcc_requires_signed_package_bytes_and_never_clears_cpp_findings():
    vex = runpy.run_path("scripts/runtime-vex.py")
    rows = runpy.run_path("scripts/runtime-risk.py")["baseline"]().values()
    gcc = [r for r in rows if r["package"] == "libgcc-s1"]
    assert len(gcc) == 7
    for arch, sha in vex["LIBGCC"].items():
        evidence = dict(image="current", files={"libgcc_s.so.1": sha})
        runtime = dict(architecture=arch, image="current", glibc=dict(paths=dict(mapped=[]), libgcc=evidence))
        for row in gcc:
            assert vex["analysis"](row, runtime)["state"] == "not_affected"
            for change in (dict(package="libstdc++6"), dict(advisory="new"), dict(version="new")):
                assert vex["analysis"](dict(row, **change), runtime)["state"] == "in_triage"
        for change in (dict(files={}), dict(files={"libgcc_s.so.1": "other"}),
                       dict(files={"libgcc_s.so.1": sha, "opt/core/libs/libgcc_s.so.1": sha}), dict(image="old")):
            runtime["glibc"]["libgcc"] = dict(evidence, **change)
            assert vex["analysis"](gcc[0], runtime)["state"] == "in_triage"


@pytest.mark.parametrize("cve,jar,loaded", [
    ("CVE-2025-48924", "commons-lang-2.6.jar", "org.apache.commons.lang.StringUtils"),
    ("CVE-2024-47855", "json-lib-2.4-jdk15.jar", "net.sf.json.util.JSONTokener"),
])
def test_zap_backports_require_compiled_and_loaded_replacements(cve, jar, loaded):
    vex = runpy.run_path("scripts/runtime-vex.py")
    rows = runpy.run_path("scripts/runtime-risk.py")["baseline"]().values()
    row, = [r for r in rows if r["advisory"] == cve]
    proof = json.loads((ROOT / "deploy/runtime-components.lock.json").read_bytes())["zap"]
    runtime = dict(glibc=dict(paths={}), classes={jar: [loaded]}, build=proof)
    assert vex["analysis"](row, runtime)["state"] == "resolved"
    for field in (proof["classpath"], proof["dependencies"]["libraries"]):
        original = field[jar]
        field[jar] = proof["replacements"][jar]["original"]
        with pytest.raises(ValueError, match="replacement"):
            vex["analysis"](row, runtime)
        field[jar] = original
    with pytest.raises(ValueError, match="replacement"):
        vex["analysis"](row, dict(runtime, classes={}))


def test_json_parser_patch_requires_exact_source_and_unique_edit(tmp_path):
    parser = runpy.run_path("deploy/rebuild/patch_json.py")
    archive = tmp_path / "wrong.tar.xz"
    archive.write_bytes(b"unexpected")
    with pytest.raises(ValueError, match="Unexpected json-lib source"):
        parser["rebuild"](archive, None, None)
    marker = "                        back();"
    for text in ("", marker * 2):
        with pytest.raises(ValueError, match="Unexpected JSONTokener"):
            parser["patch"](text)
    assert parser["patch"](marker).strip().splitlines()[0] == "if (!more()) return 0;"


def test_zap_launcher_restricts_configuration_to_generated_plan(monkeypatch):
    import os
    import sys

    args = ["zap.sh", "-cmd", "-dir", "/tmp/zap", "-config", "autoupdate.checkOnStart=false",
            "-config", "autoupdate.installAddonUpdates=false", "-autorun", "/tmp/vibeaudit-inputs/zap.yaml"]
    calls = []
    monkeypatch.setattr(os, "chdir", lambda path: None)
    monkeypatch.setattr(os, "execv", lambda path, cmd: calls.append(cmd))
    for invalid in (args[:-1], args[:-1] + ["/tmp/other.yaml"], args + ["-config", "foo=bar"]):
        monkeypatch.setattr(sys, "argv", invalid)
        with pytest.raises(SystemExit, match="generated"):
            runpy.run_path("deploy/external/zap_launcher.py")
    assert calls == []
    monkeypatch.setattr(sys, "argv", args)
    runpy.run_path("deploy/external/zap_launcher.py")
    assert len(calls) == 1 and calls[0][-9:] == args[1:]


def test_the_sqlite_probe_rejects_a_build_with_r_tree():
    # #330 builds SQLite without SQLITE_ENABLE_RTREE. The host's SQLite has R-Tree (and FTS5, which the probe also
    # rejects), so every capability it should not have is named, R-Tree among them, rather than only the first found.
    import sqlite3
    probe = runpy.run_path(str(ROOT / "scripts/probe-candidate.py"))
    with sqlite3.connect(":memory:") as db:
        if "rtree" not in {name for name, in db.execute("SELECT name FROM pragma_module_list")}:
            pytest.skip("this host's SQLite has no R-Tree to reject")
        with pytest.raises(ValueError) as rejected:
            probe["sqlite_capabilities"](db)
    assert {"rtree", "rtree_i32"} <= set(str(rejected.value).split(": ", 1)[1].split(", "))


def test_the_runtime_receipt_rejects_a_measured_sqlite_with_r_tree():
    # The second check, on the probe's sqlite.json as CI collects it: the same capabilities the probe refuses.
    check = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))["check_sqlite_proof"]
    proof = {"modules": ["pragma_module_list"], "zipfile_functions": [], "version": "3.55.0"}
    check(proof)
    for module in ("rtree", "rtree_i32", "fts5"):
        with pytest.raises(ValueError, match="Unexpected SQLite runtime capabilities"):
            check(dict(proof, modules=["pragma_module_list", module]))


def test_each_advisory_a_sqlite_build_tools_node_embeds_still_has_is_listed_as_reviewed():
    # #339: Node 24.24.0's node:sqlite (SQLite 3.54.1) and libsql 0.5.29 (SQLite 3.45.1) are older than the self-built
    # 3.55.0 and built with FTS5 and R-Tree, so an advisory applies to them while it is open or fixed only in a later
    # SQLite, whatever the self-built SQLite's set-asides. Each is reviewed on what opens them.
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    both, libsql, neither = {"node:sqlite", "libsql"}, {"libsql"}, set()
    # Tracker status and fixed_version -> which builds list it, and whether it asks for review.
    cases = {
        "CVE-OPEN": ("open", None, both, False),
        "CVE-LATER": ("resolved", "3.55.0-1", both, False),
        "CVE-BETWEEN": ("resolved", "3.50.0-1", libsql, False),
        "CVE-OLDER": ("resolved", "3.45.0-1", neither, False),
        # Fixed in node:sqlite's own release, so that build has the fix; libsql's older one does not.
        "CVE-SAME": ("resolved", "3.54.1-1", libsql, False),
        # Debian's version syntax: a repacked source, a prerelease of 3.54.1 (so 3.54.1 has the fix), an epoch, a
        # fourth number, and the ten 2019 entries the tracker lists with a fossil check-in.
        "CVE-DFSG": ("resolved", "3.55.1+dfsg-1", both, False),
        "CVE-TILDE": ("resolved", "3.54.1~rc1-1", libsql, False),
        "CVE-EPOCH": ("resolved", "1:3.50.0-1", libsql, False),
        "CVE-FOURTH": ("resolved", "3.54.1.1-1", both, False),
        "CVE-FOSSIL": ("resolved", "3.30.1+fossil191229-1", neither, False),
        # "0": Debian's own build was never affected. Left out, as the tracker says so.
        "CVE-NEVER": ("resolved", "0", neither, False),
        # What cannot be read is not taken as fixed: it is listed and asks for review.
        "CVE-NO-VERSION": ("resolved", None, both, True),
        "CVE-UNREADABLE": ("resolved", "unknown-1", both, True),
        "CVE-UNSETTLED": ("undetermined", None, both, True),
    }
    def entry(status, fixed):
        sid = dict(status=status, repositories={"sid": "3.55.0-1"}, **({"fixed_version": fixed} if fixed else {}))
        return {"description": "SQLite", "releases": {"sid": sid}}
    data = {"sqlite3": {advisory: entry(status, fixed) for advisory, (status, fixed, _, _) in cases.items()}}
    rows = tracker["embedded_sqlite_status"](data)
    assert {(row["source"], row["advisory"]) for row in rows} == {
        (source, advisory) for advisory, (_, _, sources, _) in cases.items() for source in sources}
    for row in rows:
        status, fixed, _, review = cases[row["advisory"]]
        assert row["version"] == {"node:sqlite": "3.54.1", "libsql": "3.45.1"}[row["source"]]
        assert (row["status"], row["fixed_in"], row["review"]) == ("open", fixed if status == "resolved" else None, review)
        assert "verify absence" not in row["scope"]
    with pytest.raises(ValueError, match="Incomplete"):
        tracker["embedded_sqlite_status"]({"sqlite3": {}})


def test_the_runtime_lock_lists_the_advisories_the_embedded_sqlite_builds_still_have():
    # The lock's rows come from the live tracker; here they are held to the rule: each embedded build, at the version
    # the monitor reviews, with every advisory still open against the self-built 3.55.0 among its own, all reviewed.
    tracker = runpy.run_path(str(ROOT / "scripts/check-debian-security.py"))
    locked = [row for row in json.loads((ROOT / "deploy/runtime-components.lock.json").read_bytes())["native_advisories"]
              if row["source"] in tracker["EMBEDDED"]]
    for source, (version, reason) in tracker["EMBEDDED"].items():
        own = [row for row in locked if row["source"] == source]
        assert tracker["SQLITE_WATCH"] <= {row["advisory"] for row in own}
        assert all((row["version"], row["scope"], row["status"], row["review"]) == (version, reason, "open", False)
                   for row in own)
    # The older build has every advisory the newer one has, and more.
    advisories = {source: {row["advisory"] for row in locked if row["source"] == source} for source in tracker["EMBEDDED"]}
    assert advisories["node:sqlite"] < advisories["libsql"]


def test_native_advisories_compare_regardless_of_the_order_of_their_sources():
    # One advisory is listed once per SQLite build (#339); the tracker's output need not list them in the lock's order.
    verify = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))["verify_advisories"]
    locked = json.loads((ROOT / "deploy/runtime-components.lock.json").read_bytes())["native_advisories"]
    verify(list(reversed(locked)))
    with pytest.raises(ValueError):
        verify([dict(locked[0], version="0.0.0"), *locked[1:]])


def test_the_probe_measures_the_sqlite_a_node_executable_embeds():
    # #339: tools-node's Node embeds its own SQLite (node:sqlite); the probe reports it so the lock can pin it. The Node the
    # fixture tests use (VIBEAUDIT_TEST_NODE, Node 24 or later) is an official build too, which compiles FTS5 and R-Tree
    # in; libsql is only in the image.
    from test_fixtures import node_runtime
    node = node_runtime()
    if node is None:
        pytest.skip("Node 24 or later not provisioned (set VIBEAUDIT_TEST_NODE)")
    probe = runpy.run_path(str(ROOT / "scripts/probe-candidate.py"))
    measured = probe["embedded_sqlite"](node)
    assert set(measured) == {"node:sqlite"}
    built = measured["node:sqlite"]
    assert re.fullmatch(r"3\.\d+\.\d+", built["version"])
    assert {"rtree", "rtree_i32", "fts5"} <= set(built["modules"]) and "ENABLE_FTS5" in built["options"]
    assert built["modules"] == sorted(built["modules"]) and built["options"] == sorted(built["options"])


def test_the_runtime_receipt_pins_the_sqlite_copies_tools_node_embeds():
    # #339: what the probe measured in tools-node must be what the lock records, with the versions the advisory monitor
    # reviews; a Node or libsql upgrade changes them and asks for a new review rather than passing unnoticed.
    check = runpy.run_path(str(ROOT / "scripts/runtime-provenance.py"))["check_embedded_sqlite"]
    measured = {"node:sqlite": {"version": "3.54.1", "options": ["ENABLE_FTS5"], "modules": ["fts5", "rtree"]},
                "libsql": {"version": "3.45.1", "options": ["ENABLE_FTS5"], "modules": ["fts5", "fsdir", "rtree"]}}
    check(measured, measured)
    changed = dict(measured, libsql=dict(measured["libsql"], modules=["fts5", "rtree"]))
    upgraded = dict(measured, **{"node:sqlite": dict(measured["node:sqlite"], version="3.55.0")})
    for proof, locked in ((changed, measured), (upgraded, upgraded), ({"node:sqlite": measured["node:sqlite"]}, measured),
                          (measured, None)):
        with pytest.raises(ValueError, match="embedded SQLite"):
            check(proof, locked)
