"""Pull a pinned index with bounded retries and return the verified reference."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

DIGEST = "sha256:5a5a84b19854a9ffaa54082c166ff4ec27473a361e496e5ea167f298f2da9722"
PRIMARY = "public.ecr.aws/docker/library/postgres@" + DIGEST
MIRROR = "docker.io/library/postgres@" + DIGEST
SEMGREP = "semgrep/semgrep@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402"
ZAP = "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
MIRRORS = {PRIMARY: MIRROR, SEMGREP: "mirror.gcr.io/" + SEMGREP,
           ZAP: ZAP.replace("ghcr.io/zaproxy/zaproxy", "docker.io/zaproxy/zap-stable")}
TRANSIENT = re.compile(r"toomanyrequests|rate exceeded|data limit exceeded|too many requests|"
                       r"\b(?:429|502|503|504)\b|i/o timeout|context deadline exceeded|"
                       r"connection (?:reset|refused)|temporary failure in name resolution|TLS handshake timeout", re.I)


def selected():
    ref = os.getenv("VIBEAUDIT_POSTGRES_IMAGE", PRIMARY)
    if ref not in (PRIMARY, MIRROR):
        raise ValueError("Unapproved PostgreSQL repository or digest")
    return ref


def inspect(ref):
    raw = subprocess.check_output(["docker", "image", "inspect", ref, "--format", "{{json .RepoDigests}}"],
                                  timeout=20, text=True)
    accepted = {ref, ref.removeprefix("docker.io/"), ref.removeprefix("docker.io/library/")}
    if not accepted.intersection(json.loads(raw)):
        raise ValueError("Repository digest mismatch")


def pull(primary=PRIMARY):
    for attempt, ref in enumerate((primary, MIRRORS[primary]) * 2):
        try:
            result = subprocess.run(["docker", "pull", ref], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, timeout=90 if primary == PRIMARY else 240)
        except subprocess.TimeoutExpired:
            reason = "timeout"
        else:
            if result.returncode == 0:
                inspect(ref)
                return ref
            if not TRANSIENT.search(result.stdout) or re.search(
                    r"digest mismatch|verification failed|x509:|unauthorized|denied|manifest unknown", result.stdout, re.I):
                raise RuntimeError("Image pull rejected: " + result.stdout[-500:])
            reason = "registry unavailable or throttled"
        print(f"Image pull attempt {attempt+1} at {ref.split('/')[0]}: {reason}", file=sys.stderr)
        if attempt == 1:
            time.sleep(5)
    raise RuntimeError("Both pinned sources unavailable")


def semgrep_recipe(ref):
    source = Path("deploy/external/Dockerfile.semgrep").read_text(encoding="utf-8")
    stage = f"FROM {SEMGREP} AS upstream"
    if ref not in (SEMGREP, MIRRORS[SEMGREP]) or source.splitlines().count(stage) != 1:
        raise ValueError("Unexpected Semgrep source")
    return source.replace(stage, f"FROM {ref} AS upstream")


def start(ref):
    subprocess.run(["docker", "run", "--pull=never", "-d", "--name", "va-postgres", "-p", "127.0.0.1:5432:5432",
                    "-e", "POSTGRES_USER=vibeaudit_test", "-e", "POSTGRES_PASSWORD=ci-only-throwaway",
                    "-e", "POSTGRES_DB=vibeaudit_test", ref], check=True, stdout=subprocess.DEVNULL, timeout=45)
    for _ in range(50):
        if subprocess.run(["docker", "exec", "va-postgres", "pg_isready", "-h", "127.0.0.1",
                           "-U", "vibeaudit_test", "-d", "vibeaudit_test"], stdout=subprocess.DEVNULL,
                          timeout=10).returncode == 0:
            return
        time.sleep(2)
    raise RuntimeError("PostgreSQL did not become ready")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", action="store_true")
    parser.add_argument("--selected", action="store_true")
    parser.add_argument("--historical", choices=(SEMGREP, ZAP))
    parser.add_argument("--recipe", type=Path)
    args = parser.parse_args()
    if args.historical and (args.start or args.selected) or args.recipe and args.historical != SEMGREP:
        parser.error("Invalid historical image options")
    image = selected() if args.selected else pull(args.historical or PRIMARY)
    if args.recipe:
        args.recipe.write_text(semgrep_recipe(image), encoding="utf-8")
    if args.start:
        start(image)
    print(image)
