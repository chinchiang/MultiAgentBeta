"""Build twice on the native runner. Do not publish or modify production image pins."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
AUDIT = runpy.run_path(str(ROOT / "scripts/image-audit.py"))
TRIVY = AUDIT["TRIVY"]
ROLES = ("semgrep", "zap", "pyrit", "schemathesis")


def inventory(bill):
    """Compare component identities, occurrences and hashes, excluding document UUIDs and times."""
    rows = []
    for item in bill["components"]:
        paths = sorted(p["value"] for p in item.get("properties", []) if p["name"] == "aquasecurity:trivy:FilePath")
        hashes = sorted((h["alg"], h["content"]) for h in item.get("hashes", []))
        rows.append([item["type"], item["name"], item.get("version", ""), item.get("purl", ""), paths, hashes])
    if not rows:
        raise ValueError("Empty inventory")
    return sorted(rows)


def fingerprint(path, arch):
    with tarfile.open(path) as archive:
        def blob(digest):
            data = archive.extractfile("blobs/sha256/" + digest.removeprefix("sha256:")).read()
            if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("Invalid image digest")
            return json.loads(data)

        entry, = json.load(archive.extractfile("index.json"))["manifests"]
        manifest = blob(entry["digest"])
        config = blob(manifest["config"]["digest"])
        if config["architecture"] != arch or config["os"] != "linux":
            raise ValueError("Unexpected platform")
        return {"manifest": entry["digest"], "config": manifest["config"]["digest"],
                "layers": config["rootfs"]["diff_ids"]}


STAGES = {
    "semgrep": ("semgrep", "build", "core-build"),
    "zap": ("zap", "buildpython", "verified"),
    "pyrit": ("tools", "pyrit-input", "pyrit-build"),
    "schemathesis": ("tools", "schema-input", "schema-build"),
}


def offline_recipe(role, source):
    # Select only the final projection and the install stage. No registry FROM,
    # ADD, or other network inputs may enter this phase.
    recipe, seed, stage = STAGES[role]
    tail = source.split(f"FROM {seed} AS {stage}\n")[1]
    install = tail.split("\nFROM ")[0]
    if recipe == "tools":
        final = source.split(f"FROM scratch AS {role}\n")[1].split("\nFROM ")[0]
    else:
        final = tail.split("FROM scratch\n")[1]
    result = f"FROM localinput AS {stage}\n{install}\nFROM scratch\n{final}"
    if any(line.startswith("ADD ") or (line.startswith("RUN ") and not line.startswith("RUN --network=none "))
           for line in result.splitlines()):
        raise ValueError("Network input in offline recipe")
    return result


def prepare(role, arch, layout):
    recipe, seed, _ = STAGES[role]
    dockerfile = Path(f"deploy/rebuild/Dockerfile.{recipe}")
    subprocess.run(["bash", "scripts/retry-rate-limited.sh", "docker", "buildx", "build",
                    "--no-cache", "--provenance=false", "--target", seed,
                    "--platform", "linux/" + arch, "--build-arg", "SOURCE_DATE_EPOCH=1797897600",
                    "--output", f"type=oci,tar=false,dest={layout}", "-f", str(dockerfile), "deploy"], check=True)
    manifest, = json.loads((layout / "index.json").read_bytes())["manifests"]
    return f"oci-layout://{layout}@{manifest['digest']}", offline_recipe(role, dockerfile.read_text())


def build(role, arch, directory, cache, prepared):
    directory.mkdir()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "image.tar"
        context, dockerfile = prepared
        subprocess.run(["docker", "buildx", "build", "--no-cache", "--provenance=false",
                        "--platform", "linux/" + arch, "--build-arg", "SOURCE_DATE_EPOCH=1797897600",
                        "--output", f"type=docker,rewrite-timestamp=true,dest={path}",
                        "--network=none", "--build-context", f"localinput={context}",
                        "-f", "-", "deploy"], input=dockerfile, text=True, check=True)
        result = fingerprint(path, arch)
        isolated = ["docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
                    "--security-opt=no-new-privileges", "--tmpfs", "/tmp:mode=1777"]
        bill = directory / "inventory.cdx.json"
        scan = [*isolated, "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{path}:/image.tar:ro",
                "-v", f"{cache}:/cache:ro", TRIVY, "image", "--cache-dir", "/cache", "--cache-backend", "memory",
                "--disable-telemetry", "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--input", "/image.tar"]
        for output, flags in [(bill, ["--format", "cyclonedx"]),
                              (directory / "vulnerabilities.json", ["--format", "json", "--scanners", "vuln"])]:
            with output.open("wb") as out:
                subprocess.run([*scan, *flags], stdout=out, check=True)
        rows = inventory(json.loads(bill.read_bytes()))
        if not any(row[3].startswith("pkg:maven/" if role == "zap" else f"pkg:pypi/{role}@") for row in rows):
            raise ValueError(f"Missing {role} from inventory")
        result["components"] = len(rows)
        result["inventory"] = hashlib.sha256(json.dumps(rows).encode()).hexdigest()
        loaded = subprocess.check_output(["docker", "load", "-i", str(path)], text=True).strip().split()[-1]
        if loaded not in (result["config"], result["manifest"]):
            raise ValueError("Loaded a different image")
        with (directory / "probe.log").open("wb") as out:
            subprocess.run([*isolated, "--hostname", "localhost", "--tmpfs", "/out:mode=1777", "--pids-limit", "256",
                            "--entrypoint", "python3", "-v", f"{ROOT}/scripts/probe-candidate.py:/probe.py:ro",
                            "-v", f"{ROOT}/fixtures/semgrep-rules.yml:/rules.yml:ro",
                            "-v", f"{ROOT}/deploy/external/check_zap.py:/check_zap.py:ro", loaded,
                            "-I", "/probe.py", role], stdout=out, stderr=subprocess.STDOUT, check=True, timeout=180)
        if role == "zap":
            receipt = subprocess.check_output([*isolated, "--entrypoint", "python3", loaded, "-I", "-c",
                                               'print(open("/zap/build.json").read())'], timeout=30)
            (directory / "build.json").write_bytes(receipt)
            result["jar_sha256"] = json.loads(receipt)["jar_sha256"]
        if role == "pyrit" and os.getenv("SQLITE_TRIAL"):
            trial = (Path(os.environ["SQLITE_TRIAL"]) / "libsqlite3.so.0").resolve(strict=True)
            with (directory / "sqlite.log").open("wb") as out:
                subprocess.run([*isolated, "--hostname", "localhost", "--entrypoint", "python3",
                                "-v", f"{trial}:/opt/sqlite/libsqlite3.so.0:ro", "-e", "LD_LIBRARY_PATH=/opt/sqlite",
                                "-v", f"{ROOT}/scripts/probe-candidate.py:/probe.py:ro",
                                loaded, "-I", "/probe.py", role, "sqlite"], stdout=out, stderr=subprocess.STDOUT,
                               check=True, timeout=180)
            result["trial_sqlite"] = hashlib.sha256(trial.read_bytes()).hexdigest()
        (directory / "identity.json").write_text(json.dumps(result, indent=2) + "\n")
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=ROLES)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as db, tempfile.TemporaryDirectory() as inputs:
        cache = Path(db)
        AUDIT["refresh_db"](cache)
        if args.role == "zap":
            AUDIT["refresh_db"](cache, java=True)
        prepared = prepare(args.role, arch, Path(inputs) / "input")
        (args.output / "offline.Dockerfile").write_text(prepared[1])
        (args.output / "host.json").write_text(json.dumps({
            "role": args.role, "arch": arch, "input": prepared[0].split("@")[-1],
            "boot": hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest()}))
        first, second = [build(args.role, arch, args.output / name, cache, prepared) for name in ("first", "second")]
    print(json.dumps([first, second], indent=2))
    if first != second:
        raise SystemExit("Rebuild mismatch: " + ", ".join(k for k in first if first[k] != second[k]))


if __name__ == "__main__":
    main()
