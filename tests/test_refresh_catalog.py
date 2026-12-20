import importlib.util
import json
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _script(catalogs):
    spec = importlib.util.spec_from_file_location("refresh_catalog", REPO / "scripts" / "refresh-catalog.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT = catalogs
    return module


def test_fetch_keeps_the_evidence_entries_it_does_not_fetch(tmp_path, monkeypatch):
    # --fetch rebuilds source-lock.json from SPECS. The no-access pages kept as evidence have a lock entry with a note
    # and no spec; rewriting the lock must carry them over, not drop them. Each fetch here returns what the lock already
    # records, as an unchanged upstream would, so the rewritten lock must equal the committed one byte for byte.
    catalogs = tmp_path / "catalogs"
    shutil.copytree(REPO / "catalogs", catalogs)
    recorded = (catalogs / "source-lock.json").read_bytes()
    lock = json.loads(recorded)
    assert {name for name, entry in lock.items() if "note" in entry} == {
        "llm-2026-download-denied.html", "agentic-2026-download-denied.html"}
    script = _script(catalogs)
    monkeypatch.setattr(script, "fetch", lambda item: (item[0], lock[item[0]]))
    monkeypatch.setattr(sys, "argv", ["refresh-catalog.py", "--fetch"])
    assert script.main() == 0
    assert (catalogs / "source-lock.json").read_bytes() == recorded


def test_fetch_prefers_what_it_fetched_over_a_kept_entry_of_the_same_name(tmp_path, monkeypatch):
    # Once a spec names a file that only a kept evidence entry named before, the fetched entry is the one recorded:
    # the old entry, note and all, must not overwrite it.
    catalogs = tmp_path / "catalogs"
    shutil.copytree(REPO / "catalogs", catalogs)
    lock = json.loads((catalogs / "source-lock.json").read_bytes())
    script = _script(catalogs)
    name = "llm-2026-download-denied.html"
    script.source(name, "https://genai.owasp.org/example.pdf")
    fetched = {"url": "https://genai.owasp.org/example.pdf", "commit": None, "file": "sources/" + name,
               "sha256": lock[name]["sha256"], "final_url": "https://genai.owasp.org/example.pdf",
               "retrieved_at": "2026-12-20T00:00:00+00:00"}
    monkeypatch.setattr(script, "fetch", lambda item: (item[0], fetched if item[0] == name else lock[item[0]]))
    monkeypatch.setattr(sys, "argv", ["refresh-catalog.py", "--fetch"])
    assert script.main() == 0
    rewritten = json.loads((catalogs / "source-lock.json").read_bytes())
    assert rewritten[name] == fetched
    assert rewritten["agentic-2026-download-denied.html"] == lock["agentic-2026-download-denied.html"]
