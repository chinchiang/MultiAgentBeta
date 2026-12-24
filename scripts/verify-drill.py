"""Validate a synthetic cross-host recovery receipt against an independent handoff."""
import argparse
import json
import math
from pathlib import Path
import re

SCHEMA = "vibe-audit/isolated-recovery/v1"


def verify(receipt, run, revision, snapshot):
    if (not re.fullmatch(r"[1-9][0-9]*-[1-9][0-9]*", run) or not re.fullmatch("[a-f0-9]{40}", revision)
            or not re.fullmatch("[a-f0-9]{64}", snapshot)
            or receipt["schema"] != SCHEMA or receipt["environment"] != "synthetic"
            or receipt["run"] != run or receipt["commit"] != revision or receipt["ciphertext_sha256"] != snapshot
            or receipt["target"] != "drill_cut" or receipt["source"] == receipt["receiver"]
            or any(not re.fullmatch("[a-f0-9]{64}", receipt[k]) for k in ("source", "receiver"))
            or type(receipt["writes"]) is not int or receipt["writes"] < 2
            or any(receipt[k] is not True for k in ("backup_verified", "tables_equal", "evidence_verified", "lease_fenced"))):
        raise ValueError("Incomplete or replayed isolated recovery evidence")
    point, loss, ready = (receipt[k] for k in ("point", "loss", "ready"))
    if (any(type(t) not in (float, int) or not math.isfinite(t) for t in (point, loss, ready))
            or not 0 < point <= loss <= ready or loss - point > 60 or ready - loss > 180):
        raise ValueError("Invalid clock or recovery budget exceeded")
    return {"environment": "synthetic", "rpo_seconds": loss - point, "rto_seconds": ready - loss}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("run")
    parser.add_argument("revision")
    parser.add_argument("snapshot")
    args = parser.parse_args()
    print(json.dumps(verify(json.loads(args.receipt.read_bytes()), args.run, args.revision, args.snapshot)))
