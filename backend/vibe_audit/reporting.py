"""Markdown and SARIF 2.1.0 report rendering for completed or partial runs.

All untrusted text (from models, scanners, targets or operator input) is escaped
before it enters Markdown or SARIF output so viewers never interpret embedded
HTML, links, or bidirectional control characters.
"""
from __future__ import annotations

import copy
import html
import re
from typing import Any

from .messages import zh
from .snapshot import UNREDACTED

# Report languages: English (the default, for existing callers) and Traditional Chinese for the console's Chinese interface.
REPORT_LANGUAGES = ("en", "zh-Hant")
_REPORT_TEXT = {
    "en": {
        "run": "Run: {id}",
        "retest": "Retest of: {parent} (findings: {findings})",
        "mode": "Mode: {mode} | Status: {status}",
        "error": "Error: {error}",
        "note": "Incomplete report; workflow has not finished",
        "findings": "## Findings",
        "evidence": "  Evidence: {ids}",
        "gaps": "## Coverage gaps",
        "executions": "## Executions",
        "limits": "## Capability limits",
        "sep": ", ",
        "execution": "- {case}: {status} — {reason}",
        "counter": "  Challenger counterevidence: {text}",
        "missing": "  Challenger missing evidence: {text}",
        "retested": "  Retest {run}: {outcome}",
        "unconfirmed": "  Retest {run}: the operator did not confirm the model-designed oracle of {cases}, so this pass resolves nothing",
    },
    "zh-Hant": {
        "run": "執行：{id}",
        "retest": "複測對象：{parent}（發現：{findings}）",
        "mode": "模式：{mode}｜狀態：{status}",
        "error": "錯誤：{error}",
        "note": "報告未完整；流程尚未結束",
        "findings": "## 發現",
        "evidence": "  證據：{ids}",
        "gaps": "## 涵蓋缺口",
        "executions": "## 執行紀錄",
        "limits": "## 能力限制",
        "sep": "、",
        "execution": "- {case}：{status} — {reason}",
        "counter": "  反證審查員的反證：{text}",
        "missing": "  反證審查員指出缺少的證據：{text}",
        "retested": "  複測 {run}：{outcome}",
        "unconfirmed": "  複測 {run}：操作者沒有確認 {cases} 由模型設計的 oracle，這次通過不算修正",
    },
}
# Chinese labels for the codes a report shows, the same wording as the console. Unknown codes stay as they are.
_REPORT_LABELS_ZH = {
    "run_status": {
        "created": "待啟動",
        "awaiting_approval": "待核准案例",
        "running": "執行中",
        "cancelling": "停止中",
        "cancelled": "已停止",
        "completed": "已完成",
        "incomplete": "未完整完成",
        "blocked": "受阻",
        "failed": "執行失敗",
    },
    "execution_status": {
        "pass": "未觀測到違規",
        "fail": "觀測到違規",
        "inconclusive": "證據不足",
        "blocked": "受阻",
        "execution_error": "執行錯誤",
        "outcome_unknown": "結果不明",
    },
    "mode": {"demo": "合成示範", "live": "實際評估"},
    "severity": {"critical": "嚴重", "high": "高", "medium": "中", "low": "低", "info": "資訊"},
    "state": {
        "hypothesis": "待驗證假設",
        "corroborated_static": "靜態佐證",
        "validated_dynamic": "動態驗證",
        "refuted": "已排除",
        "inconclusive": "尚無定論",
        "resolved_in_retest": "複測已修正",
    },
    "retest_outcome": {
        "pass": "全部通過",
        "fail": "再次觀測到違規",
        "inconclusive": "證據不足",
        "untraced": "沒有可追溯的案例",
    },
    "note": {
        "SYNTHETIC DEMO ONLY: not real model or application validation": "僅為合成示範：不是真實模型或應用程式的驗證",
        "Results cover only executed cases and available evidence; unresolved gaps remain visible": "結果只涵蓋已執行的案例與現有證據；未解決的缺口會保持可見",
    },
}


def decisive_retest(entry: dict) -> bool:
    """Whether a linked retest's outcome decides its finding's state: a fail always does; a pass only when the operator
    confirmed every model-designed oracle among its cases."""
    return entry.get("outcome") == "fail" or (entry.get("outcome") == "pass" and not entry.get("unconfirmed_oracles"))


def report_summary(run: dict, *, evidence_checked: bool = False) -> dict:
    """Derive the view without changing the persisted run or inferring success from an empty result."""
    status = run.get("status", "unknown")
    workflow = {"completed": "finished", "incomplete": "finished", "created": "pending",
                "awaiting_approval": "awaiting_approval", "running": "running", "cancelling": "cancelling",
                "cancelled": "cancelled", "failed": "failed", "blocked": "blocked"}.get(status, "unknown")
    executions = run.get("executions", [])
    unresolved = sum(item.get("status") not in {"pass", "fail"} for item in executions)
    gaps = len(run.get("gaps", []))
    if (status == "completed" and run.get("stage") == "complete" and "gaps" in run and "executions" in run
            and not gaps and not unresolved and not run.get("workers_pending_cleanup")):
        coverage = "complete"
    elif executions or gaps or workflow == "finished":
        coverage = "partial"
    else:
        coverage = "unverified"
    # Only the export endpoint reads and verifies the artifacts. This says nothing about model accuracy.
    integrity = "unchecked"
    if evidence_checked:
        integrity = "verified" if run.get("artifacts") else "absent"
    return {"workflow": workflow, "coverage": coverage, "gap_count": gaps,
            "unresolved_count": unresolved, "evidence_integrity": integrity}


def _summary_line(summary: dict, lang: str) -> str:
    if lang == "en":
        return ("Workflow: {workflow} | Coverage: {coverage} | Gaps: {gap_count} | "
                "Unresolved cases: {unresolved_count} | Evidence integrity: {evidence_integrity}").format(**summary)
    labels = {"finished": "已結束", "pending": "待啟動", "unknown": "未知", "complete": "完整",
              "partial": "部分涵蓋", "unverified": "尚未驗證", "verified": "已核對", "absent": "無證據檔",
              "unchecked": "未核對", **_REPORT_LABELS_ZH["run_status"]}
    return ("流程：{workflow}｜涵蓋完整性：{coverage}｜缺口：{gap_count}｜"
            "未決案例：{unresolved_count}｜證據完整性：{evidence_integrity}").format(
                **{key: labels.get(value, value) for key, value in summary.items()})


def report_markdown(run: dict, lang: str = "en", *, evidence_checked: bool = False) -> str:
    if lang not in REPORT_LANGUAGES:
        raise ValueError("Unsupported report language")
    text = _REPORT_TEXT[lang]
    summary = report_summary(run, evidence_checked=evidence_checked)

    # Escape untrusted values before Markdown consumers can interpret them.
    def safe(value):
        # quote=False: an apostrophe as &#x27; would have its # escaped below and show as raw entity text.
        # Line breaks, other controls and bidi or zero-width marks become spaces, as in SARIF: a value cannot break
        # out of its line, nor hide or reorder text for the reader.
        value = _SARIF_HIDDEN.sub(" ", html.escape(str(value), quote=False))
        # GFM links a bare URL or www. name without any brackets, so those are defanged too.
        value = re.sub(r"(?i)\bwww\.", "www[.]", value.replace("://", "[:]//"))
        return "".join("\\" + c if c in "\\\x60*_{}[]()#!|" else c for c in value)

    run = copy.deepcopy(run)
    # Real values went to the models as written: the operator's notice stands in the header too, before any finding.
    # Picked while the limitations still read in English, so it is found in either report.
    relaxed = [index for index, value in enumerate(run.get("limitations", [])) if str(value).startswith(UNREDACTED)]
    if lang == "zh-Hant":
        # Codes become labels before escaping, so every value still passes through safe().
        def label(kind, value):
            return _REPORT_LABELS_ZH[kind].get(value, value) if isinstance(value, str) else value

        run["status"] = label("run_status", run.get("status"))
        run["mode"] = label("mode", run.get("mode"))
        if "report_note" in run:
            run["report_note"] = label("note", run["report_note"])

        # The engine's own fixed text reads in Chinese; model, scanner and target text stays as it is.
        def said(value):
            return zh(value) or value

        if run.get("error"):
            run["error"] = said(run["error"])
        run["gaps"] = [said(value) for value in run["gaps"]]
        run["limitations"] = [said(value) for value in run.get("limitations", [])]
        for finding in run["findings"]:
            finding["severity"] = label("severity", finding["severity"])
            finding["state"] = label("state", finding["state"])
            finding["title"] = said(finding["title"])
        for execution in run["executions"]:
            execution["status"] = label("execution_status", execution["status"])
            execution["reason"] = said(execution.get("reason", ""))
    for key in ("name", "id", "mode", "status", "report_note"):
        if key in run:
            run[key] = safe(run[key])
    challenges: dict[str, list[dict]] = {}
    for item in run.get("challenges") or []:
        challenges.setdefault(item.get("finding_id"), []).append(item)

    def outcome(value):
        return _REPORT_LABELS_ZH["retest_outcome"].get(value, value) if lang == "zh-Hant" else value

    for finding in run["findings"]:
        challenged = challenges.get(finding.get("id"), [])
        # Model and run text is escaped before it fills the fixed wording.
        finding["notes"] = [
            *(text["counter"].format(text=safe(str(item["counterevidence"])[:1000])) for item in challenged if item.get("counterevidence")),
            *(text["missing"].format(text=safe(str(item["missing_evidence"])[:1000])) for item in challenged if item.get("missing_evidence")),
            *(text["retested"].format(run=safe(item.get("run_id")), outcome=safe(outcome(item.get("outcome")))) for item in finding.get("retests", [])),
            *(text["unconfirmed"].format(run=safe(item.get("run_id")), cases=text["sep"].join(safe(str(c)) for c in item["unconfirmed_oracles"]))
              for item in finding.get("retests", []) if item.get("unconfirmed_oracles")),
        ]
        for key in ("severity", "state", "title"):
            finding[key] = safe(finding[key])
        finding["evidence_ids"] = [safe(value) for value in finding["evidence_ids"]]
    for execution in run["executions"]:
        for key in ("case_id", "status", "reason"):
            execution[key] = safe(execution[key])
    run["gaps"] = [safe(value) for value in run["gaps"]]
    manifest = run.get("manifest") or {}
    # A retest report says what it re-checks, so a clean result is not read as a fresh assessment.
    retest = (
        [text["retest"].format(parent=safe(manifest["parent_run_id"]), findings=text["sep"].join(safe(value) for value in manifest.get("parent_finding_ids", [])))]
        if manifest.get("parent_run_id")
        else []
    )
    error = [text["error"].format(error=safe(run["error"]))] if run.get("error") else []
    notices = [safe(run["limitations"][index]) for index in relaxed]
    lines = [
        f"# {run['name']}",
        "",
        text["run"].format(id=run["id"]),
        *retest,
        text["mode"].format(mode=run["mode"], status=run["status"]),
        _summary_line(summary, lang),
        *error,
        *notices,
        "",
        run.get("report_note", text["note"]),
        "",
        text["findings"],
        "",
    ]
    for f in run["findings"]:
        lines.extend([f"- [{f['severity']} / {f['state']}] {f['title']}", text["evidence"].format(ids=text["sep"].join(f["evidence_ids"])), *f["notes"]])
    lines.extend(["", text["gaps"], ""] + ["- " + str(g) for g in run["gaps"]])
    lines.extend(["", text["executions"], ""] + [text["execution"].format(case=e["case_id"], status=e["status"], reason=e["reason"]) for e in run["executions"]])
    lines.extend(["", text["limits"], ""] + ["- " + safe(value) for value in run.get("limitations", [])])
    return "\n".join(lines)


SARIF_LEVELS = {
    "validated_dynamic": "error",
    "corroborated_static": "warning",
    "hypothesis": "note",
    "inconclusive": "note",
    "refuted": "none",
    "resolved_in_retest": "none",
}
# Line breaks, other controls and bidi or zero-width marks, which can hide or reorder text in a viewer.
_SARIF_HIDDEN = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def sarif_text(value, limit=1000):
    """Plain SARIF message text: titles come from models and scanners, so they cannot carry embedded links.

    SARIF 2.1.0 (3.11.6) reads [text](target) in plain text as a link and requires a literal
    bracket to be escaped with a backslash. Backslashes before a bracket are doubled, so none
    can cancel that escape; other backslashes, as in Windows paths, stay as they are.
    """
    text = " ".join(_SARIF_HIDDEN.sub(" ", str(value)).split())
    if len(text) > limit:
        text = text[: limit - 1] + "\u2026"
    return re.sub(r"(\\*)([\[\]])", lambda m: m.group(1) * 2 + "\\" + m.group(2), text)


def report_sarif(run: dict, *, evidence_checked: bool = False) -> dict:
    # The level follows how far the evidence got: only an observed failure is an error.
    cases = {c["id"]: c for c in run.get("cases", [])}
    exercised = {e["evidence_id"]: cases[e["case_id"]] for e in run.get("executions", []) if e.get("case_id") in cases}
    results = []
    for f in run["findings"]:
        case = next((exercised[e] for e in f["evidence_ids"] if e in exercised), None)
        # A scanner's own rule ID names a static result better than its CWE.
        rule = f.get("rule_id") or f.get("cwe")
        location: dict[str, Any]
        if f.get("file"):
            # A lockfile (OSV) or Gitleaks result can lack a line; it still names the file.
            line = f.get("line") if isinstance(f.get("line"), int) and f["line"] > 0 else None
            location = {"physicalLocation": {"artifactLocation": {"uri": f["file"]}, **({"region": {"startLine": line}} if line else {})}}
        elif case:
            # A black-box finding lives at the endpoint it was observed on, not at a source line.
            rule = rule or "blackbox-observation"
            path = case.get("path") or "/"
            location = {
                "physicalLocation": {"artifactLocation": {"uri": run["manifest"].get("target_url", "").rstrip("/") + path}},
                "logicalLocations": [{"name": case.get("method", "GET") + " " + path, "kind": "resource"}],
            }
        else:
            # No file or endpoint is known, but the finding is reported rather than dropped.
            location = {"logicalLocations": [{"name": sarif_text(run["name"]), "kind": "module"}]}
        result: dict[str, Any] = {
            "ruleId": rule or "security-hypothesis",
            "level": SARIF_LEVELS.get(f["state"], "warning"),
            "message": {"text": sarif_text(f["title"])},
            "locations": [location],
            "properties": {"evidenceState": f["state"], "severity": f["severity"], "runId": run["id"], "synthetic": run["mode"] == "demo"},
        }
        if f.get("retests"):
            result["properties"]["retests"] = [{"runId": item.get("run_id"), "outcome": item.get("outcome")} for item in f["retests"]]
        if f["state"] == "resolved_in_retest":
            passed: dict = next((r for r in reversed(f["retests"]) if r.get("outcome") == "pass" and decisive_retest(r)), {})
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": sarif_text("Every linked retest case passed in run " + str(passed.get("run_id")))}]
        if f["state"] == "refuted":
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": sarif_text("Refuted by the local operator citing black-box evidence " + ", ".join(map(str, f.get("counterevidence", []))))}]
        results.append(result)
    manifest = run.get("manifest") or {}
    properties: dict[str, Any] = {
        "runId": run["id"], "mode": run["mode"], "synthetic": run["mode"] == "demo",
        "status": run.get("status", "unknown"), "stage": run.get("stage", "unknown"),
        "report_summary": report_summary(run, evidence_checked=evidence_checked),
        "coverageGaps": [sarif_text(value) for value in run.get("gaps", [])],
        "capabilityLimits": [sarif_text(value) for value in run.get("limitations", [])],
        "caseOutcomes": [{"caseId": sarif_text(item["case_id"]), "status": sarif_text(item["status"])}
                         for item in run.get("executions", [])],
    }
    if manifest.get("parent_run_id"):
        properties.update(retestOf=manifest["parent_run_id"], retestedFindingIds=list(manifest.get("parent_finding_ids", [])))
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "Vibe Audit", "version": "0.2.1"}}, "results": results, "properties": properties}],
    }
