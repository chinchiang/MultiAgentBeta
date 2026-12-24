"""Verify release and JAR attestations offline using independently obtained trust roots."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

REPO = "chinchiang/MultiAgentBeta"


def verify(directory, jar, version, commit, roots, release_bundle, jar_bundle):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version) or not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("Expected trusted tag and commit")
    base = "vibe-audit-" + version[1:]
    names = {base + suffix for suffix in (".zip", ".cdx.json", "-runtime.json")}
    names.update(f"{base}-{role}-{arch}.cdx.json" for role in ("tools", "tools-python", "tools-node", "osv", "gitleaks")
                 for arch in ("amd64", "arm64"))
    sums = directory / (base + ".SHA256SUMS")
    if ({p.name for p in directory.iterdir()} != names | {sums.name}
            or any(p.is_symlink() or not p.is_file() for p in [*directory.iterdir(), jar])):
        raise ValueError("Expected exact release asset set")
    lines = [hashlib.sha256((directory / name).read_bytes()).hexdigest() + "  " + name for name in names]
    if sorted(lines) != sorted(sums.read_text(encoding="ascii").splitlines()):
        raise ValueError("Release checksum mismatch")
    proof = json.loads((directory / (base + "-runtime.json")).read_bytes())
    jars = sorted((row["architecture"], row["build"]["jar_sha256"]) for row in proof["runtimes"] if row["role"] == "zap")
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    if proof["commit"] != commit or jars != [("amd64", digest), ("arm64", digest)]:
        raise ValueError("Wrong runtime commit or JAR")
    for path in [sums, *(directory / name for name in sorted(names)), jar]:
        bundle = jar_bundle if path == jar else release_bundle
        subprocess.run(["gh", "attestation", "verify", str(path.resolve()), "--repo", REPO,
                        "--bundle", str(bundle), "--custom-trusted-root", str(roots),
                        "--signer-workflow", REPO + "/.github/workflows/release.yml",
                        "--source-digest", commit, "--source-ref", "refs/tags/" + version,
                        "--deny-self-hosted-runners", "--predicate-type", "https://slsa.dev/provenance/v1"],
                       timeout=60, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("directory", "jar", "roots", "release_bundle", "jar_bundle"):
        parser.add_argument(key, type=Path)
    parser.add_argument("version")
    parser.add_argument("commit")
    verify(**vars(parser.parse_args()))
    print("Verified 14 release files and the separate JAR")
