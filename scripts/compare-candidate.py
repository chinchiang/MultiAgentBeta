"""Compare independent native runners, including both offline assemblies on each."""
import argparse
import json
from pathlib import Path
import runpy

BUILD = runpy.run_path(str(Path(__file__).with_name("rebuild-candidate.py")))


def compare(root, role, runner):
    arch = {"ubuntu-24.04": "amd64", "ubuntu-24.04-arm": "arm64"}[runner]
    hosts = set()
    identities = []
    for replica in ("a", "b"):
        folder = root / f"candidate-{role}-{runner}-{replica}"
        host = json.loads((folder / "host.json").read_bytes())
        if (host["arch"], host["role"]) != (arch, role) or not host["boot"]:
            raise ValueError("Unexpected runner")
        hosts.add(host["boot"])
        for name in ("first", "second"):
            identity = json.loads((folder / name / "identity.json").read_bytes())
            if not all(identity[key] for key in ("manifest", "config", "layers", "components", "inventory")):
                raise ValueError("Incomplete build identity")
            identities.append(identity)
    if len(hosts) != 2:
        raise ValueError("Same kernel boot for both replicas")
    if any(item != identities[0] for item in identities):
        raise ValueError(f"Cross-host mismatch for {role}/{arch}")
    return dict(role=role, arch=arch, **identities[0])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    for role in BUILD["ROLES"]:
        for runner in ("ubuntu-24.04", "ubuntu-24.04-arm"):
            print(json.dumps(compare(args.directory, role, runner)))
