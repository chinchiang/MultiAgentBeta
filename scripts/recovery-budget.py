"""Gate a synthetic recovery drill using ordered timestamps in seconds."""
import json
import sys

point, loss, ready = map(float, sys.argv[1:])
rpo = loss - point
rto = ready - loss
passed = 0 <= rpo <= 60 and 0 <= rto <= 180
print(json.dumps(dict(schema="vibe-audit/recovery-drill/v1", rpo_seconds=rpo, rto_seconds=rto,
                      rpo_limit_seconds=60, rto_limit_seconds=180, passed=passed), allow_nan=False))
sys.exit(0 if passed else 1)
