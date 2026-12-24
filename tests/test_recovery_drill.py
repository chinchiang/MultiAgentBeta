import json
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.parametrize("age,elapsed,passed", [(60, 180, True), (61, 1, False), (1, 181, False), (-1, 1, False), (1, -1, False)])
def test_recovery_budget(tmp_path, age, elapsed, passed):
    path = Path("scripts/recovery-budget.py")
    result = subprocess.run([sys.executable, str(path), "100", str(100 + age), str(100 + age + elapsed)],
                            capture_output=True, text=True)
    receipt = json.loads(result.stdout)
    assert receipt["rto_seconds"] == elapsed
    assert receipt["rpo_seconds"] == age
    assert receipt["passed"] is passed
    assert result.returncode == (0 if passed else 1)
