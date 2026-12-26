import { useCallback, useEffect, useState } from "react";
import { api, download } from "./api";
import { getLang, t } from "./i18n";
import { say } from "./messages";
import type { Finding, Run, TestCase } from "./types";
import {
  Badge,
  Empty,
  Field,
  Icon,
  Panel,
  SafeText,
  SEVERITY,
  STATES,
  STATUS,
  date,
  executionResult,
  record,
  short,
} from "./ui";

const REPORT_FORMATS = () =>
  [
    ["markdown", "Markdown", "md"],
    ["json", t("完整 JSON", "Full JSON"), "json"],
    ["sarif", "SARIF", "sarif"],
  ] as const;

export function ReportMenu({ run }: { run: Run }) {
  const [error, setError] = useState("");
  async function save(format: string, extension: string) {
    setError("");
    try {
      await download(
        `/runs/${encodeURIComponent(run.id)}/report?format=${format}&lang=${getLang()}`,
        `vibe-audit-${run.id.slice(0, 8)}.${extension}`,
      );
    } catch (e) {
      setError(
        t(
          `匯出失敗：${e instanceof Error ? e.message : String(e)}`,
          `Export failed: ${e instanceof Error ? e.message : String(e)}`,
        ),
      );
    }
  }
  return (
    <details className="download-menu">
      <summary className="button secondary small">
        <Icon name="download" size={15} />
        {t("匯出報告", "Export report")}
      </summary>
      <div>
        {REPORT_FORMATS().map(([format, label, extension]) => (
          <button type="button" key={format} onClick={() => void save(format, extension)}>
            {label}
            <Icon name="download" size={13} />
          </button>
        ))}
        {error && (
          <p className="download-error" role="alert">
            {error}
          </p>
        )}
      </div>
    </details>
  );
}

export function CaseCard({
  testCase: c,
  executions,
  oracleCheck,
}: {
  testCase: TestCase;
  executions: Record<string, unknown>[];
  /** Offered for a model-designed case awaiting approval: only a pass of an oracle the operator checked can resolve a finding in a retest. */
  oracleCheck?: { checked: boolean; toggle: () => void };
}) {
  return (
    <div className="case-card">
      <div className="case-top">
        <span className="trace-connector" />
        <div>
          <code>{c.id}</code>
          <h4>{say(c.title)}</h4>
        </div>
        <Badge
          value={
            executions.length
              ? String(executionResult(executions[executions.length - 1]).status ?? "inconclusive")
              : "created"
          }
        >
          {executions.length ? undefined : t("尚未執行", "Not run yet")}
        </Badge>
      </div>
      <div className="case-route">
        <span>{c.method}</span>
        <code>{c.path}</code>
        <small>
          {c.adapter}
          {c.designed_by === "model" ? t(" · 模型設計", " · model-designed") : ""}
        </small>
      </div>
      <div className="case-oracle">
        <strong>Oracle</strong>
        <code>{c.oracle.kind}</code>
        <span>
          {c.observation_mode === "instrumented_observation"
            ? t("含內部觀測", "Includes internal observation")
            : t("外部觀測", "External observation")}
        </span>
        <span>
          {c.repetitions} {t("次驗證", "verifications")}
        </span>
      </div>
      <details className="text-details">
        <summary>{t("必要觀測與案例契約", "Required observations and case contract")}</summary>
        <SafeText
          value={{
            identity: c.identity,
            headers: c.headers,
            body: c.body,
            designed_by: c.designed_by ?? "operator",
            required_observations: c.oracle.required_observations,
            forbidden_text: c.oracle.forbidden_text,
            allowed_statuses: c.oracle.allowed_statuses,
            expected_role: c.oracle.expected_role,
            preconditions: c.preconditions,
            side_effects: c.side_effects,
            cleanup: c.cleanup,
            source_digest: c.source_digest,
            threat_model_hash: c.threat_model_hash,
            hash: c.hash,
          }}
        />
      </details>
      {oracleCheck && (
        <label className="oracle-check">
          <input type="checkbox" checked={oracleCheck.checked} onChange={oracleCheck.toggle} />
          {t(
            "已檢查這個 oracle：禁止出現的文字與 positive control 確實代表受保護的資料，允許的狀態碼確實是拒絕",
            "I checked this oracle: its forbidden text and positive controls stand for the protected data, and its allowed statuses are denials",
          )}
        </label>
      )}
    </div>
  );
}

export function Findings({
  run,
  onEvidence,
  onUpdated,
}: {
  run: Run;
  onEvidence: (id: string) => void;
  onUpdated?: (run: Run) => void;
}) {
  const findings = run.findings ?? [];
  const [filter, setFilter] = useState("all");
  const filtered = filter === "all" ? findings : findings.filter((f) => f.state === filter);
  return (
    <>
      <div className="finding-toolbar">
        <p>
          {t(
            "嚴重度與證據狀態分別記錄，尚待驗證的假設不會顯示為已證實。",
            "Severity and evidence state are recorded separately; an unverified hypothesis is never shown as confirmed.",
          )}
        </p>
        <label className="sr-only" htmlFor="finding-filter">
          {t("篩選證據狀態", "Filter by evidence state")}
        </label>
        <select id="finding-filter" value={filter} onChange={(e) => setFilter(e.target.value)}>
          <option value="all">{t("全部證據狀態", "All evidence states")}</option>
          {Object.entries(STATES).map(([key, label]) => (
            <option value={key} key={key}>
              {label}
            </option>
          ))}
        </select>
      </div>
      {filtered.length ? (
        filtered.map((f) => (
          <article className="finding-card" key={f.id}>
            <div className="finding-header">
              <span className={`severity ${f.severity}`}>{SEVERITY[f.severity] ?? f.severity}</span>
              <code>{f.id}</code>
              <Badge value={f.state}>{STATES[f.state] ?? f.state}</Badge>
            </div>
            <h3>{say(f.title)}</h3>
            <p>{say(f.description)}</p>
            {f.file && (
              <div className="finding-location">
                <Icon name="code" size={15} />
                <code>
                  {f.file}
                  {f.line ? `:${f.line}` : ""}
                </code>
                {f.cwe && <span>{f.cwe}</span>}
              </div>
            )}
            <div className="finding-links">
              <div>
                <span>{t("提出者", "Raised by")}</span>
                {f.agent_ids?.length
                  ? f.agent_ids.map((id) => <code key={id}>{id}</code>)
                  : t("未記錄", "Not recorded")}
              </div>
              <div>
                <span>{t("威脅", "Threats")}</span>
                {f.threat_ids?.length
                  ? f.threat_ids.map((id) => <code key={id}>{id}</code>)
                  : t("未關聯", "Not linked")}
              </div>
              <div>
                <span>{t("證據", "Evidence")}</span>
                {f.evidence_ids?.length
                  ? f.evidence_ids.map((id) => (
                      <button type="button" className="evidence-link" key={id} onClick={() => onEvidence(id)}>
                        {short(id)}
                        <Icon name="arrow" size={10} />
                      </button>
                    ))
                  : t("待補足", "Still needed")}
              </div>
            </div>
            <DecisionControl run={run} finding={f} onUpdated={onUpdated} />
          </article>
        ))
      ) : (
        <Empty
          title={
            findings.length
              ? t("沒有符合篩選的發現", "No findings match the filter")
              : t("目前沒有安全發現", "No security findings yet")
          }
        >
          {t(
            "請同時查看執行狀態、涵蓋範圍與驗證缺口；空白清單不等於安全保證。",
            "Check the execution status, coverage and verification gaps too; an empty list is not a security guarantee.",
          )}
        </Empty>
      )}
    </>
  );
}

// Mirrors the backend decision rules: only a black-box execution of this run can
// count as counterevidence, a refutation needs a pass, and an observed violation
// is never decided away - it needs a linked retest.
function DecisionControl({ run, finding, onUpdated }: { run: Run; finding: Finding; onUpdated?: (run: Run) => void }) {
  const [decision, setDecision] = useState<"refuted" | "inconclusive">("inconclusive");
  const [rationale, setRationale] = useState("");
  const [evidenceIds, setEvidenceIds] = useState<string[]>([]);
  const [threatIds, setThreatIds] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const applicable = finding.threat_ids.length ? finding.threat_ids : threatIds;
  const executions = new Map((run.executions ?? []).map((e) => [String(record(e).evidence_id ?? ""), e]));
  const caseThreats = (evidenceId: string) =>
    new Set(
      run.cases.find((c) => c.id === String(record(executions.get(evidenceId) ?? {}).case_id ?? ""))?.threat_ids ?? [],
    );
  const countsThreat = (evidenceId: string, threats: string[]) =>
    threats.length ? [...threats].some((t) => caseThreats(evidenceId).has(t)) : false;
  const candidates = run.artifacts
    .map(record)
    .filter((a) => a.producer === "blackbox-worker" && !finding.evidence_ids.includes(String(a.id)));
  const needThreats = !finding.threat_ids.length;
  if (finding.state === "validated_dynamic")
    return (
      <p className="field-hint">
        {t(
          "已觀測到違規的發現不能在此排除；請建立修補複測驗證修正。",
          "A finding with an observed violation cannot be refuted here; create a remediation retest to verify the fix.",
        )}
      </p>
    );
  if (finding.state === "resolved_in_retest")
    return (
      <p className="field-hint">
        {t(
          "已透過複測驗證修正的發現不能在此變更裁決。",
          "A finding verified as resolved in a retest cannot be changed here.",
        )}
      </p>
    );
  if (["running", "cancelling"].includes(run.status) || (!candidates.length && !finding.decisions?.length)) return null;
  async function decide() {
    setBusy(true);
    setError("");
    try {
      const next = await api<Run>(
        `/runs/${encodeURIComponent(run.id)}/findings/${encodeURIComponent(finding.id)}/decision`,
        {
          decision,
          rationale: rationale.trim(),
          evidence_ids: evidenceIds,
          threat_ids: finding.threat_ids.length ? [] : threatIds,
        },
      );
      onUpdated?.(next);
      setRationale("");
      setEvidenceIds([]);
      setThreatIds([]);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const observedFail = (run.executions ?? []).some(
    (e) =>
      String(executionResult(e).status ?? "") === "fail" &&
      applicable.some((t) => caseThreats(String(record(e).evidence_id ?? "")).has(t)),
  );
  const citedPass = evidenceIds.some((id) => String(executionResult(executions.get(id) ?? {}).status ?? "") === "pass");
  const refutedBlocked = decision === "refuted" && (observedFail || !citedPass);
  const blocked = !rationale.trim() || !evidenceIds.length || (needThreats && !threatIds.length) || refutedBlocked;
  return (
    <details className="text-details finding-decision">
      <summary>
        {t("證據裁決", "Evidence decision")}
        {finding.decisions?.length
          ? t(` · 已記錄 ${finding.decisions.length} 項`, ` · ${finding.decisions.length} recorded`)
          : ""}
      </summary>
      <p className="field-hint">
        {t(
          "只有本次執行中、與此發現威脅相關的黑箱執行紀錄可以當作反證；模型審查與掃描輸出只是來源，不能推翻自己。",
          "Only black-box executions in this run that test this finding's threats can count as counterevidence; model reviews and scanner output are its sources and cannot overturn it.",
        )}
      </p>
      {finding.decisions?.map((entry, i) => (
        <p className="field-hint" key={i}>
          #{i + 1} {entry.actor} {t("於", "on")} {date(entry.at)} {t("裁決為「", "decided “")}
          {STATES[entry.decision] ?? entry.decision}
          {t("」（原狀態：", "” (previously: ")}
          {STATES[entry.previous_state] ?? entry.previous_state}
          {t("）；理由：", "); reason: ")}
          {entry.rationale.slice(0, 200)}
          {entry.rationale.length > 200 ? "…" : ""}
        </p>
      ))}
      <div className="form-grid">
        <Field label={t("裁決", "Decision")}>
          <select value={decision} onChange={(e) => setDecision(e.target.value as "refuted" | "inconclusive")}>
            <option value="inconclusive">{t("尚無定論（證據不足）", "Inconclusive (insufficient evidence)")}</option>
            <option value="refuted">
              {t(
                "已排除（反證執行觀測到安全條件成立）",
                "Refuted (a counterevidence execution observed the security condition holding)",
              )}
            </option>
          </select>
        </Field>
      </div>
      <Field label={t("裁決理由（會存入證據紀錄）", "Rationale (stored in the evidence record)")}>
        <textarea
          value={rationale}
          onChange={(e) => setRationale(e.target.value)}
          rows={2}
          maxLength={4000}
          placeholder={t(
            "說明為什麼這些執行紀錄足以支持此裁決。",
            "Explain why these execution records are enough to support this decision.",
          )}
        />
      </Field>
      {needThreats && (
        <fieldset className="retest-findings">
          <legend>
            {t(
              "此反證所測試的威脅（此發現尚未關聯威脅）",
              "Threats tested by this counterevidence (this finding has no linked threats)",
            )}
          </legend>
          {(run.threat_model?.threats ?? []).map((t) => (
            <label key={t.id}>
              <input
                type="checkbox"
                checked={threatIds.includes(t.id)}
                onChange={(e) => {
                  const next = e.target.checked ? [...threatIds, t.id] : threatIds.filter((id) => id !== t.id);
                  setThreatIds(next);
                  setEvidenceIds((prev) => prev.filter((id) => countsThreat(id, next)));
                }}
              />
              <span>
                {say(t.title)}
                <small>{t.id}</small>
              </span>
            </label>
          ))}
          {!run.threat_model?.threats?.length && (
            <p className="field-hint">
              {t("此執行沒有威脅模型可選擇。", "This run has no threat model to choose from.")}
            </p>
          )}
        </fieldset>
      )}
      <fieldset className="retest-findings">
        <legend>{t("引用的黑箱執行證據", "Cited black-box execution evidence")}</legend>
        {candidates.map((artifact) => {
          const id = String(artifact.id);
          const ex = executions.get(id);
          const status = String(executionResult(ex ?? {}).status ?? "inconclusive");
          const usable = countsThreat(id, applicable);
          return (
            <label key={id} className={usable ? "" : "muted"}>
              <input
                type="checkbox"
                checked={evidenceIds.includes(id)}
                disabled={!usable}
                onChange={(e) =>
                  setEvidenceIds(e.target.checked ? [...evidenceIds, id] : evidenceIds.filter((v) => v !== id))
                }
              />
              <span>
                {String(record(ex ?? {}).case_id ?? t("未記錄案例", "Case not recorded"))}
                <small>
                  {short(id)} · {STATUS[status] ?? status}
                </small>
              </span>
            </label>
          );
        })}
        {!candidates.length && (
          <p className="field-hint">
            {t("此執行沒有可引用的黑箱執行證據。", "This run has no black-box execution evidence to cite.")}
          </p>
        )}
        {needThreats && !threatIds.length && (
          <p className="field-hint">
            {t(
              "先選擇反證所測試的威脅，才會開放可用的執行證據。",
              "Choose the threats the counterevidence tests first; the available execution evidence then becomes selectable.",
            )}
          </p>
        )}
      </fieldset>
      {decision === "refuted" && observedFail && (
        <p className="field-hint">
          {t(
            "此執行已有測試這些威脅的案例觀測到違規，後端不會接受「已排除」；請改為「尚無定論」或以修補複測驗證。",
            "A case in this run that tests these threats already observed a violation, so the backend will not accept Refuted; choose Inconclusive or verify with a remediation retest.",
          )}
        </p>
      )}
      {decision === "refuted" && !observedFail && !citedPass && (
        <p className="field-hint">
          {t(
            "「已排除」需要至少一筆被引用執行觀測到安全條件成立（pass）。",
            "Refuted needs at least one cited execution that observed the security condition holding (pass).",
          )}
        </p>
      )}
      {error && (
        <p className="inline-warning" role="alert">
          {error}
        </p>
      )}
      <button type="button" className="button secondary small" disabled={busy || blocked} onClick={() => void decide()}>
        {busy ? t("記錄中…", "Recording…") : t("記錄證據裁決", "Record evidence decision")}
      </button>
    </details>
  );
}

export function EvidenceBrowser({ run, focusId }: { run: Run; focusId: string }) {
  const [data, setData] = useState<Record<string, unknown>>({});
  const [loading, setLoading] = useState("");
  const [error, setError] = useState("");
  const artifacts = run.artifacts.map(record);
  const load = useCallback(
    async (id: string) => {
      setLoading(id);
      setError("");
      try {
        const result = await api<unknown>(`/runs/${encodeURIComponent(run.id)}/evidence/${encodeURIComponent(id)}`);
        setData((prev) => ({ ...prev, [id]: result }));
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setLoading("");
      }
    },
    [run.id],
  );
  const known = artifacts.some((a) => a.id === focusId);
  useEffect(() => {
    if (!focusId || !known) return;
    void load(focusId);
    const timer = window.setTimeout(
      () => document.getElementById(`artifact-${focusId}`)?.scrollIntoView({ behavior: "smooth", block: "center" }),
      80,
    );
    return () => window.clearTimeout(timer);
  }, [focusId, known, load]);
  if (!artifacts.length) return null;
  return (
    <Panel title={t("可驗證的證據檔案", "Verifiable evidence files")} eyebrow="EVIDENCE REGISTER">
      <p className="panel-copy evidence-intro">
        {t(
          "開啟時由後端核對內容摘要；證據 ID 可連回發現與執行紀錄。",
          "On opening, the backend checks the content digest; evidence IDs link back to findings and execution records.",
        )}
      </p>
      {error && (
        <div className="inline-warning" role="alert">
          {error}
        </div>
      )}
      <div className="artifact-list">
        {artifacts.map((artifact) => {
          const id = String(artifact.id);
          return (
            <div className={`artifact ${id === focusId ? "highlight" : ""}`} id={`artifact-${id}`} key={id}>
              <div className="artifact-top">
                <Icon name="file" size={18} />
                <div>
                  <strong>{String(artifact.producer ?? t("證據", "Evidence"))}</strong>
                  <code>{id}</code>
                </div>
                <button
                  type="button"
                  className="button secondary small"
                  disabled={!!loading}
                  onClick={() => void load(id)}
                >
                  {loading === id
                    ? t("核對中…", "Checking…")
                    : id in data
                      ? t("重新核對", "Check again")
                      : t("檢視證據", "View evidence")}
                </button>
              </div>
              <div className="artifact-hash">
                <span>SHA-256</span>
                <code>{String(artifact.sha256 ?? t("未記錄", "Not recorded"))}</code>
              </div>
              {id in data && <SafeText value={data[id]} />}
            </div>
          );
        })}
      </div>
    </Panel>
  );
}
