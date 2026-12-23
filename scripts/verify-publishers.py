"""Require GitHub-signed build provenance for each locked upstream OCI index."""
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "semgrep": ("semgrep/semgrep", "semgrep/semgrep-proprietary"),
    "zap": ("ghcr.io/zaproxy/zaproxy", "zaproxy/zaproxy"),
}


def verify(lock):
    if set(lock) != set(SOURCES):
        raise ValueError("Incomplete publisher list")
    failed = []
    for role, (repo, source) in SOURCES.items():
        ref = lock[role]["reference"]
        if not re.fullmatch(re.escape(repo) + "@sha256:[0-9a-f]{64}", ref):
            raise ValueError(f"Invalid index for {role}")
        uri = "oci://" + ("docker.io/" if role == "semgrep" else "") + ref
        command = ["gh", "attestation", "verify", uri, "--repo", source, "--signer-repo", source,
                   "--predicate-type", "https://slsa.dev/provenance/v1"]
        for location, flags in (("GitHub", []), ("OCI", ["--bundle-from-oci"])):
            try:
                subprocess.run(command + flags, check=True, timeout=120)
            except (OSError, subprocess.SubprocessError):
                continue
            print(f"{role}: verified {ref} via {location}")
            break
        else:
            failed.append(role)
    if failed:
        raise ValueError("Publisher verification incomplete: " + ", ".join(failed))


if __name__ == "__main__":
    try:
        verify(json.loads((ROOT / "deploy/external-images.lock.json").read_text(encoding="utf-8")))
    except ValueError as error:
        sys.exit(str(error))
