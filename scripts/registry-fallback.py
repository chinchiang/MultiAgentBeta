"""BuildKit source policy for exact Docker Official Image index mirrors."""
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def policy(lock):
    if set(lock) != {"golang", "rust", "node", "python"}:
        raise ValueError("Unexpected mirror scope")
    rules = []
    for name, entry in sorted(lock.items()):
        if not re.fullmatch("sha256:[0-9a-f]{64}", entry["index"]):
            raise ValueError("Unpinned fallback")
        suffix = "/library/" + name + "@" + entry["index"]
        rules.append({"action": "CONVERT",
                      "selector": {"identifier": "docker-image://public.ecr.aws/docker" + suffix, "matchType": "EXACT"},
                      "updates": {"identifier": "docker-image://docker.io" + suffix}})
    return {"rules": rules}


if __name__ == "__main__":
    print(json.dumps(policy(json.loads((ROOT / "deploy/base-images.lock.json").read_bytes()))))
