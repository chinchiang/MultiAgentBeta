"""Compare ZAP libraries with Maven Central. Signature bytes do not establish publisher identity."""
import argparse
import hashlib
import json
import random
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "deploy/zap-maven.lock.json"
MISSING = {"ezmorph-1.0.6.jar", "json-lib-2.4-jdk15.jar"}


def sources(entries, dependencies):
    # The original Maven input is checked before the Debian replacement.
    libraries = dependencies["libraries"].copy()
    zap = json.loads((ROOT / "deploy/runtime-components.lock.json").read_bytes())["zap"]
    if MISSING - zap["replacements"].keys():
        raise ValueError("Unsigned Maven input still in use")
    for name, replacement in {**zap["replacements"], zap["httpclient"]["name"]: zap["httpclient"]}.items():
        if (libraries[name] != replacement["sha256"] or zap["classpath"][name] != replacement["sha256"]
                or replacement["original"] == replacement["sha256"]):
            raise ValueError("Unexpected ZAP replacement: " + name)
        libraries[name] = replacement["original"]
    files = list(libraries.items())
    for plugin in dependencies["plugins"].values():
        files.extend((Path(path).name, digest) for path, digest in plugin["nested"].items())
    if len(files) != len(entries) or dict(files) != {n: row["sha256"] for n, row in entries.items()}:
        raise ValueError("Incomplete or substituted Maven inventory")
    for name, row in entries.items():
        group, artifact, version = (row[k] for k in ("group", "artifact", "version"))
        if (not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", part)
                    for part in [*group.split("."), artifact, version])
                or name != f"{artifact}-{version}" + ("-jdk15.jar" if artifact == "json-lib" else ".jar")):
            raise ValueError("Invalid Maven coordinates")
        sig = row["signature_sha256"]
        if name in MISSING:
            if sig is not None or row["issuer_key_id"] is not None:
                raise ValueError("Review new signature")
        elif (not re.fullmatch("[0-9a-f]{64}", sig or "")
              or not re.fullmatch("[0-9A-F]{16}", row["issuer_key_id"] or "")):
            raise ValueError("Missing signature evidence")
        url = f"https://repo.maven.apache.org/maven2/{group.replace('.', '/')}/{artifact}/{version}/{name}"
        yield url, row["sha256"]
        yield url + ".asc", sig


TRIES = 5
# Every fetch of a run draws on one waiting budget: 114 files that each wait out a long rate limit from the start would
# take hours, past the job's timeout, where failing says nothing about why.
WAITING = {"seconds_left": 15 * 60}


def _wait(attempt, error=None):
    # Maven Central rate-limits shared runners for longer than seconds (#251): 15, 30, 60 and 120 seconds with up to a
    # quarter more, so parallel jobs do not retry in step, or longer when Retry-After asks, two minutes at most. A
    # shorter Retry-After, even 0, does not shorten the backoff.
    base = 15 * 2 ** attempt
    backoff = base + random.uniform(0, base / 4)  # noqa: S311  (spreads retries apart, not a secret)
    retry_after = error.headers.get("Retry-After") if error is not None and error.headers is not None else None
    if retry_after is not None and retry_after.strip().isdigit():
        return max(min(int(retry_after), 120), backoff)
    return backoff


def fetch(url):
    for attempt in range(TRIES):
        error = None
        try:
            with urlopen(url, timeout=30) as response:
                return response.read(32 * 1024 * 1024)
        except HTTPError as failure:
            if failure.code == 404:
                return None
            if failure.code not in (429, 500, 502, 503, 504) or attempt == TRIES - 1:
                raise
            error = failure
        except (URLError, TimeoutError):
            if attempt == TRIES - 1:
                raise
        wait = _wait(attempt, error)
        if wait > WAITING["seconds_left"]:
            raise RuntimeError(f"Maven Central kept failing or rate-limited this run past {15 * 60} seconds of "
                               f"waiting; try again later: {url}")
        WAITING["seconds_left"] -= wait
        time.sleep(wait)


KEYS = {project: f"https://downloads.apache.org/{project}/KEYS"
        for project in ("commons", "httpcomponents", "logging")}
KEYS["jackson"] = "https://raw.githubusercontent.com/FasterXML/jackson/main/KEYS"


KEYS["brotli4j"] = "https://github.com/hyperxpro.gpg"


def check_status(status, signer):
    packets = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] ")]
    valid = [p for p in packets if p[1] == "VALIDSIG"]
    if (len(valid) != 1 or len(valid[0]) != 12 or valid[0][2] != signer["signing"]
            or valid[0][11] != signer["primary"] or int(valid[0][9]) != signer["hash_algorithm"]
            or signer["hash_algorithm"] not in (8, 9, 10)
            or any(p[1] in {"BADSIG", "ERRSIG", "REVKEYSIG", "EXPKEYSIG", "EXPSIG", "NO_PUBKEY"} for p in packets)):
        raise ValueError("Untrusted OpenPGP signer or digest")


def authenticate(artifacts, signers, read_keys):
    with tempfile.TemporaryDirectory() as tmp:
        for project in sorted({s["project"] for s in signers.values()}):
            home = Path(tmp) / project
            home.mkdir(mode=0o700)
            gpg = ["gpg", "--no-options", "--no-autostart", "--homedir", str(home), "--batch", "--no-auto-key-retrieve"]
            subprocess.run([*gpg, "--import"], input=read_keys(project), capture_output=True, check=True, timeout=60)
            for name, signer in signers.items():
                if signer["project"] != project or signer["hash_algorithm"] == 2:
                    continue
                target = home / "artifact.jar"
                signature = home / "artifact.asc"
                target.write_bytes(artifacts[name])
                signature.write_bytes(artifacts[name + ".asc"])
                status = subprocess.run([*gpg, "--status-fd", "1", "--verify", str(signature), str(target)],
                                        capture_output=True, check=True, timeout=30)
                check_status(status.stdout.decode("utf-8", "replace"), signer)


def continuity(entries, signers):
    # Keyserver lookups can corroborate a signature, never establish project membership.
    ledger = json.loads((ROOT / "deploy/maven-continuity.lock.json").read_bytes())
    if set(ledger) != set(entries) - set(signers) - MISSING:
        raise ValueError("Incomplete Maven review register")
    for name, row in ledger.items():
        if (row["review"] not in {"expired", "legacy", "unbound"}
                or not all(re.fullmatch("[0-9A-F]{40}", row[field]) for field in ("primary", "signing"))
                or row["signing"][-16:] != entries[name]["issuer_key_id"]
                or (row["hash_algorithm"] == 2) != (row["review"] == "legacy")):
            raise ValueError("Invalid fallback key record")
    return ledger


def coverage(entries, signers):
    if (len(signers) != 27 or any(row["project"] not in KEYS
            or row["hash_algorithm"] not in (2, 8, 9, 10)
            or not all(re.fullmatch("[0-9A-F]{40}", row[field]) for field in ("signing", "primary"))
            or row["signing"][-16:] != entries[name]["issuer_key_id"] for name, row in signers.items())):
        raise ValueError("Unreviewed signer scope")
    legacy = sum(row["hash_algorithm"] == 2 for row in signers.values())
    if legacy != 4:
        raise ValueError("Review signature algorithm changes")
    ledger = continuity(entries, signers)
    return dict(verified=len(signers) - legacy, missing=len(MISSING),
                legacy_sha1=legacy + sum(s["review"] == "legacy" for s in ledger.values()),
                expired=sum(s["review"] == "expired" for s in ledger.values()),
                unbound=sum(s["review"] == "unbound" for s in ledger.values()))


def verify(items, read):
    artifacts = {}
    for url, digest in items:
        data = read(url)
        artifacts[Path(url).name] = data
        if (hashlib.sha256(data).hexdigest() if data is not None else None) != digest:
            raise ValueError("Review Maven artifact or signature drift: " + url)
    return artifacts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="Check offline copies instead of downloading")
    parser.add_argument("--continuity-keys", type=Path,
                        help="Override the bundled continuity keyring with local public keys named by key ID")
    args = parser.parse_args()
    dependencies = json.loads((ROOT / "deploy/runtime-components.lock.json").read_bytes())["zap"]["dependencies"]
    entries = json.loads(LOCK.read_bytes())
    signers = json.loads((ROOT / "deploy/maven-signers.lock.json").read_bytes())
    items = sources(entries, dependencies)
    report = coverage(entries, signers)

    def cached(url):
        path = args.cache / Path(url).name
        return path.read_bytes() if path.is_file() else None

    artifacts = verify(items, cached if args.cache else fetch)

    def read_keys(project):
        return (args.cache / "keys" / project).read_bytes() if args.cache else fetch(KEYS[project])

    authenticate(artifacts, signers, read_keys)
    # Always check continuity, even on CI. Project ownership is a separate decision.
    candidates = {name: dict(row, project=entries[name]["issuer_key_id"] if args.continuity_keys else "continuity")
                  for name, row in continuity(entries, signers).items() if row["review"] == "unbound"}

    def continuity_key(key):
        path = args.continuity_keys / key if args.continuity_keys else ROOT / "deploy/maven-continuity.asc"
        return path.read_bytes()

    authenticate(artifacts, candidates, continuity_key)
    print(f"Continuity only: {len(candidates)} signatures. Publisher identity unconfirmed.")
    print(json.dumps(report, sort_keys=True))
