"""Offline checks for external image identity and tool SBOM reconciliation."""
from datetime import UTC, datetime
import json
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
    assert len(calls) == 2
    for role, command in zip(("semgrep", "zap"), calls, strict=True):
        assert command[:3] == ["gh", "attestation", "verify"]
        assert command[3].endswith(lock[role]["reference"])
        assert command[command.index("--repo") + 1] == command[command.index("--signer-repo") + 1] == policy["SOURCES"][role][1]
        assert command[-1] == "https://slsa.dev/provenance/v1"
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
