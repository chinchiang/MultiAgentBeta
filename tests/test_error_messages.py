"""Every fixed error message the backend reports has Traditional Chinese wording for the console."""
import ast
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vibe_audit.api import create_app
from vibe_audit.messages import PATTERNS, STATUS_ZH, ZH, zh

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend" / "vibe_audit"
# The source scans below read the checkout. Mutation testing (scripts/mutation-test.py) runs a copy of the tests
# next to a mutated copy of the package, where there is no checkout to scan.
from_checkout = pytest.mark.skipif(not BACKEND.is_dir(), reason="the backend sources are not next to these tests")
CJK = re.compile(r"[一-鿿]")
RAISERS = {"PolicyError", "HTTPException", "problem", "AdapterBlocked", "ResponseLimitError", "OutcomeUnknown", "ProviderError",
           "CatalogError", "LeaseError", "ControllerBusy", "RunConflict"}
# Calls whose message argument is shown to the operator: activity events, snapshot gaps and what the snapshot leaves out
# by design, run gaps and capability limits, and the reason of an adapter execution result.
REPORTERS = {"event": 1, "note": 1, "record_event": 0, "gap": 0, "left_out": 0, "limit": 1, "_result": 1}
# The run's lists of gaps and capability limits: what is appended to either is shown to the operator.
SHOWN_LISTS = {"gaps", "limitations"}
# A ValueError is often internal, but one that a run configuration's validator raises reaches the operator: the API
# answers a refused run or profile with it.
VALIDATOR_MODULES = {"domain.py"}
# The separate benchmark tool and the table itself report nothing to the console.
SKIPPED_MODULES = {"benchmark.py", "benchmark_matching.py", "messages.py"}
def sample(node, top=True):
    """The message a site produces, with each run-specific value replaced by a placeholder."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(part.value if isinstance(part, ast.Constant) else "1" for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return sample(node.left, False) + sample(node.right, False)
    if isinstance(node, ast.GeneratorExp):
        return sample(node.elt, top)
    return None if top else "1"


def message_args(node, raisers=RAISERS):
    """The message arguments of one AST node, if it reports a message to the operator."""
    if isinstance(node, ast.Call):
        name = getattr(node.func, "id", getattr(node.func, "attr", None))
        if name in raisers:
            args = [arg for arg in node.args if not (isinstance(arg, ast.Constant) and isinstance(arg.value, int))]
            args += [keyword.value for keyword in node.keywords if keyword.arg == "detail"]
            return args[:1]
        if name in REPORTERS and len(node.args) > REPORTERS[name]:
            return [node.args[REPORTERS[name]]]
        target = getattr(node.func, "value", None)
        # run["gaps"], gaps, or run.setdefault("limitations", []): each names one of the lists shown.
        named = (getattr(target.slice, "value", None) if isinstance(target, ast.Subscript) else getattr(target, "id", None)
                 if isinstance(target, ast.Name) else target.args[0].value if isinstance(target, ast.Call) and getattr(target.func, "attr", None) == "setdefault"
                 and target.args and isinstance(target.args[0], ast.Constant) else None)
        if name in {"append", "extend"} and named in SHOWN_LISTS:
            return node.args[:1]
        return [keyword.value for keyword in node.keywords if keyword.arg == "reason"]
    if isinstance(node, ast.Dict):
        return [value for key, value in zip(node.keys, node.values) if getattr(key, "value", None) == "reason"]
    if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict)
            and any(getattr(target, "id", "").endswith("_REFUSALS") for target in node.targets)):
        # A caller's table of what it says for each request rule (request_rules.RequestRefused.rule): every value is a
        # message that caller reports.
        return list(node.value.values)
    if isinstance(node, ast.Assign) and isinstance(node.value, ast.Tuple):
        names = [getattr(target, "id", None) for target in getattr(node.targets[0], "elts", [])]
        return [node.value.elts[names.index("reason")]] if "reason" in names else []
    return []


def raise_sites():
    for path in sorted(BACKEND.glob("*.py")):
        if path.name in SKIPPED_MODULES:
            continue
        raisers = RAISERS | {"ValueError"} if path.name in VALIDATOR_MODULES else RAISERS
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            # Either branch of a conditional message is reported.
            args = [side for arg in message_args(node, raisers) for side in ([arg.body, arg.orelse] if isinstance(arg, ast.IfExp) else [arg])]
            for arg in args:
                if not (isinstance(arg, ast.Constant) and arg.value in ("", None)):
                    yield pytest.param(arg, id=f"{path.name}:{arg.lineno}:{arg.col_offset}")


def candidates(node):
    """The messages an argument can carry. A bare variable, field or call passes on text written elsewhere: another
    message (checked where it is written) or untrusted repository, model, scanner or target text, which stays as it is.
    Only the fixed fallbacks of such expressions (`x or "..."`, `.get(k, "...")`, `next(..., "...")`) are messages here."""
    text = sample(node)
    if text is not None:
        return [text]
    if isinstance(node, ast.BoolOp):
        return [text for value in node.values for text in candidates(value)]
    if isinstance(node, ast.Call) and len(node.args) == 2 and getattr(node.func, "attr", getattr(node.func, "id", None)) in {"get", "next"}:
        return candidates(node.args[1])
    return []


@from_checkout
@pytest.mark.parametrize("message", list(raise_sites()))
def test_every_reported_message_has_chinese_wording(message):
    for text in candidates(message):
        # "<value>: <value>" joins a label and a message that are both reported, and checked, elsewhere.
        if re.fullmatch(r"1: 1( — 1)?", text):
            continue
        assert zh(text) is not None, f"no Chinese wording for: {text}"


def test_messages_built_in_two_steps_have_chinese_wording():
    # policy.py builds this gap in a variable before adding it.
    assert zh("Automated threats without a provided case were not tested: T-001") == "沒有提供案例的自動化威脅未經測試：T-001"
    # answers.py picks a fallback's two messages from a table by the failure's code, so no source scan sees them (#258).
    # The English comes from that table; the Chinese is written here, one pair per code, so a code added to the table
    # without wording fails here instead of reaching the console in English.
    from vibe_audit.answers import FALLBACK_MESSAGES
    expected = {
        "refusal": ("reviewer-b 拒答；改問它的備援 local（m-local）", "reviewer-b 在白箱審查階段拒答，改由備援 local（m-local）回答"),
        "truncated": ("reviewer-b 的輸出被截斷；改問它的備援 local（m-local）", "reviewer-b 在白箱審查階段的輸出被截斷，改由備援 local（m-local）回答"),
        "empty_response": ("reviewer-b 沒有回答；改問它的備援 local（m-local）", "reviewer-b 在白箱審查階段沒有回答，改由備援 local（m-local）回答"),
    }
    assert set(FALLBACK_MESSAGES) == set(expected)
    names = {"agent": "reviewer-b", "fallback": "local", "model": "m-local"}
    for code, (asked, answered) in FALLBACK_MESSAGES.items():
        assert (zh(asked.format(**names)), zh(answered.format(**names, stage="whitebox"))) == expected[code], code


def test_the_capability_limits_the_snapshot_and_a_scan_always_state_have_chinese_wording():
    # The snapshot's fixed limit opens a list, and a scanner's tool name comes before the scan's own limit.
    from vibe_audit.snapshot import BOUNDED
    assert zh(BOUNDED) == "快照有上限；路由抽取與機密遮蔽都是啟發式，並非窮盡。未執行儲存庫的程式碼。"
    assert zh("gitleaks: 2 finding(s) named a file or line outside the staged snapshot and were not imported") == \
        "gitleaks：2 筆發現指向暫存快照之外的檔案或行號，未匯入"


def test_every_engine_written_text_of_the_demo_run_reads_in_chinese():
    import json
    run = json.loads((ROOT / "docs" / "sample-report.json").read_text(encoding="utf-8"))
    threats = run["threat_model"]["threats"]
    texts = [event["message"] for event in run["events"]] + run["gaps"] + [finding["title"] for finding in run["findings"]]
    texts += [execution["reason"] for execution in run["executions"]] + [case["title"] for case in run["cases"]]
    texts += [threat[key] for threat in threats for key in ("title", "category", "invariant", "impact")]
    missing = sorted({text for text in texts if zh(text) is None})
    assert not missing, f"engine-written demo text without Chinese wording: {missing}"


@from_checkout
def test_chinese_wording_is_chinese_and_every_entry_is_used():
    source = "\n".join(path.read_text(encoding="utf-8") for path in BACKEND.glob("*.py") if path.name != "messages.py")
    # Starlette writes these two itself.
    unused = [message for message in ZH if message not in source and message not in {"Not Found", "Method Not Allowed"}]
    assert not unused, f"entries no backend code reports: {unused}"
    for chinese in [*ZH.values(), *(template for _, template in PATTERNS)]:
        # A template may only rearrange its values with Chinese punctuation.
        assert CJK.search(chinese) or "：" in chinese, chinese
    assert not any(c in chinese for chinese in ZH.values() for c in "们这个对说为时问进"), "use Traditional Chinese"


def test_why_a_calibration_round_left_a_job_unstarted_reads_in_chinese():
    assert zh("Not started: Round cancelled") == "尚未開始：這一輪已取消"
    assert zh("Not started: Round token limit reached") == "尚未開始：已達這一輪的 token 上限"


def test_dynamic_messages_keep_their_values():
    assert zh("Automated threats without cases: T-001, T-002") == "自動化威脅沒有對應的案例：T-001, T-002"
    assert zh("Scanner resources are not pinned and verified: Isolated runtime unavailable") == "掃描器資源未經釘選與驗證：隔離執行環境無法使用"
    assert zh("Model call failed (rate_limited): Provider rate limit") == "模型呼叫失敗（rate_limited）：Provider rate limit"
    assert zh("A message from a target") is None and zh(None) is None


def test_label_and_message_joins_read_each_side_on_its_own():
    # The label, the status and the message each decide on their own; the split is at the first colon.
    assert zh("C-1: pass") == "C-1：未觀測到違規"
    assert zh("Note: Model refused the request") == "Note：模型拒絕了請求"
    assert zh("Excluded directory: x: y") == "排除的目錄：x: y"
    assert zh("Note: whatever") is None and zh("pass") is None


def test_api_errors_carry_chinese_detail(tmp_path):
    client = TestClient(create_app(data_dir=tmp_path, testing=True))
    blocked = client.get("/api/runs")
    assert blocked.status_code == 401
    assert blocked.json() == {"detail": "Local session required", "detail_zh": "需要本機 session"}
    csrf = client.get("/api/session", headers={"X-VibeAudit-Token": client.app.state.session_token}).json()["csrf_token"]
    client.headers["X-CSRF-Token"] = csrf
    # RunNotFound and Starlette's own 404 and 405 carry the Chinese wording too.
    assert client.get("/api/runs/no-such-run").json() == {"detail": "Run or artifact not found", "detail_zh": "找不到該執行或產物"}
    unknown = client.get("/api/no-such-route")
    assert unknown.status_code == 404 and unknown.json() == {"detail": "Not Found", "detail_zh": "找不到"}
    assert client.put("/api/runs").json() == {"detail": "Method Not Allowed", "detail_zh": "不允許此方法"}
    # The console reads the same table; GET /api/messages needs the session like every other route.
    table = client.get("/api/messages").json()
    assert table == {"exact": ZH, "status": STATUS_ZH, "patterns": [list(pair) for pair in PATTERNS]}
    for pattern, _ in PATTERNS:
        # Patterns are read by JavaScript too: no Python-only group, flag or lookbehind syntax.
        assert not re.search(r"\(\?(P|<[=!]|[aiLmsux])", pattern), pattern


def test_run_configuration_errors_carry_the_validator_message_in_chinese(tmp_path):
    import asyncio
    import json

    from pydantic import ValidationError

    from vibe_audit.domain import RunInput
    app = create_app(data_dir=tmp_path, testing=True)
    client = TestClient(app)
    client.headers["X-CSRF-Token"] = client.get("/api/session", headers={"X-VibeAudit-Token": app.state.session_token}).json()["csrf_token"]
    live = {"mode": "live", "source_path": ".", "target_url": "http://127.0.0.1:9000", "allowed_target_ips": ["127.0.0.1"], "budget": {}}
    # A body the run's validator refuses keeps FastAPI's list, which the console reads; pydantic's "Value error, "
    # stays in msg, and the Chinese wording is the validator's own message from the table.
    refused = client.post("/api/runs", json={**live, "models": []})
    assert refused.status_code == 422
    assert [error["msg"] for error in refused.json()["detail"]] == ["Value error, Live mode requires exactly one commander and three reviewers"]
    assert refused.json()["detail_zh"] == "實測執行需要正好一名 commander 與三名審查員"
    # A field's error names the field, as the console's English text does; a reason with no entry stays as it is. A key
    # the body should not have is sent text, so it is named <extra field> rather than by its key.
    field = client.post("/api/runs", json={"mode": "demo", "bogus": 1,
                                           "auth_profiles": [{"id": "a", "credential_env": "KEY", "role": "user"}]})
    assert field.status_code == 422
    assert field.json()["detail_zh"] == "auth_profiles.0.credential_env：憑證必須引用 VIBEAUDIT_* 環境變數；<extra field>：Extra inputs are not permitted"
    # Only reasons with no entry add no Chinese wording at all.
    extra = client.post("/api/runs", json={"mode": "demo", "bogus": 1})
    assert extra.status_code == 422 and "detail_zh" not in extra.json()
    # A derived manifest (a retest's) fails validation outside the request body: the message is the validator's,
    # without pydantic's prefix, in English and in Chinese.
    try:
        RunInput.model_validate({**live, "models": []})
    except ValidationError as error:
        response = asyncio.run(app.exception_handlers[ValidationError](None, error))
    body = json.loads(response.body)
    assert response.status_code == 422
    assert body == {"detail": "Invalid run configuration: Live mode requires exactly one commander and three reviewers",
                    "detail_zh": "執行設定無效：實測執行需要正好一名 commander 與三名審查員"}


def test_chinese_report_shows_the_run_error_in_chinese():
    import json
    from vibe_audit.service import report_markdown
    run = json.loads((ROOT / "docs" / "sample-report.json").read_text(encoding="utf-8"))
    run["error"] = "Model call budget exhausted"
    assert "錯誤：模型呼叫預算已用完" in report_markdown(run, "zh-Hant")
    assert "Error: Model call budget exhausted" in report_markdown(run, "en")


def test_broker_refusals_have_traditional_chinese_wording():
    from vibe_audit.worker_entry import BROKER_REFUSALS
    assert len(BROKER_REFUSALS) == 19
    for rule, message in BROKER_REFUSALS.items():
        chinese = zh(message)
        assert chinese is not None and CJK.search(chinese), (rule, message, chinese)
