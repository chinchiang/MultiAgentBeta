"""The live-calibration overview tables in docs/VALIDATION.md copy each run's totals from benchmark_calibration_runs.

The tables are written by hand, run by run, in both halves of the document; this keeps every copied figure equal to
the record it came from, and every recorded run listed in both languages.
"""
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUNS = json.loads((ROOT / "docs" / "real-model-acceptance-2026-10-11.json").read_text(encoding="utf-8"))["benchmark_calibration_runs"]
# An overview row: | run | code | config | completed/jobs | calls | tokens | wall clock |
COMPLETED = re.compile(r"^\d+/\d+$")
WALL = {"zh": re.compile(r"^(\d+) 分 (\d+) 秒$"), "en": re.compile(r"^(\d+) min (\d+) s$")}


def halves():
    text = (ROOT / "docs" / "VALIDATION.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    chinese, english = text.split("\n---\n")
    return {"zh": chinese, "en": english}


def overview_rows(half):
    """run name -> its overview row cells, from every table whose fourth column is completed/jobs."""
    rows = {}
    for line in half.splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if line.startswith("| run") and len(cells) == 7 and COMPLETED.match(cells[3]):
            assert cells[0] not in rows, f"{cells[0]} has two overview rows"
            rows[cells[0]] = cells
    return rows


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_every_calibration_run_has_an_overview_row_equal_to_its_record(lang):
    rows = overview_rows(halves()[lang])
    assert sorted(rows) == sorted(run["name"] for run in RUNS), "overview rows and recorded runs differ"
    for run in RUNS:
        _, _, _, completed, calls, tokens, wall = rows[run["name"]]
        assert completed == f'{run["jobs"].get("completed", 0)}/{sum(run["jobs"].values())}', run["name"]
        assert int(calls) == run["model_calls"], run["name"]
        assert int(tokens.replace(",", "")) == run["engine_charged_tokens"], run["name"]
        minutes, seconds = map(int, WALL[lang].match(wall).groups())
        assert minutes * 60 + seconds == run["wall_seconds"], run["name"]
