import { useCallback, useEffect, useState } from "react";
import { api, download } from "./api";
import { TraceRegister, RetestControl, ROLE_LABELS } from "./extensions";
import { getLang, t } from "./i18n";
import { say } from "./messages";
import type { Finding, Run, TestCase } from "./types";
import {
  Badge,
  Empty,
  Field,
  Icon,
  Metric,
  Panel,
  SafeText,
  Usage,
  PROVIDERS,
  SEVERITY,
  STAGES,
  STATES,
  STATUS,
  date,
  executionResult,
  formatNumber,
  record,
  short,
} from "./ui";

// The selected run: banner, actions, stage pipeline, metrics and the five tabs (overview, trace, findings, evidence, activity).
// Mirrors the backend's resume refusals, so the console never offers a resume that cannot succeed.
const resumable = (run: Run) =>
  !run.workers_pending_cleanup &&
  !run.usage_unknown &&
  !run.deployment_changed &&
  !run.executions.some((e) => e.status === "outcome_unknown" || e.target_state_confirmed === false);
const REPORT_FORMATS = () =>
  [
    ["markdown", "Markdown", "md"],
    ["json", t("完整 JSON", "Full JSON"), "json"],
    ["sarif", "SARIF", "sarif"],
  ] as const;
function ReportMenu({ run }: { run: Run }) {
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
export type RunAction = "start" | "cancel" | "resume" | "reconcile" | "approve-cases" | "delete";
/** What an action sends besides its kind: an approval names the model-designed cases whose oracle the operator checked. */
export type RunActionOptions = { oracleChecked?: string[] };
export function RunDetail({
  run,
  tab,
  setTab,
  action,
  busy,
  onCreated,
  onUpdated = onCreated,
}: {
  run: Run;
  tab: string;
  setTab: (tab: string) => void;
  action: (kind: RunAction, options?: RunActionOptions) => Promise<void>;
  busy: string;
  /** A new run, such as a retest. */
  onCreated?: (run: Run) => void;
  /** This run, after a change made from its findings. */
  onUpdated?: (run: Run) => void;
}) {
  const [focusEvidence, setFocusEvidence] = useState("");
  // The model-designed cases whose oracle the operator checked while reviewing the set awaiting approval.
  const [oracleChecked, setOracleChecked] = useState<string[]>([]);
  const summary = run.report_summary;
  const awaitingApproval = run.status === "awaiting_approval";
  const oracleCheck = (c: TestCase) =>
    awaitingApproval && c.designed_by === "model"
      ? {
          checked: oracleChecked.includes(c.id),
          toggle: () =>
            setOracleChecked((ids) => (ids.includes(c.id) ? ids.filter((id) => id !== c.id) : [...ids, c.id])),
        }
      : undefined;
  const stageIndex = STAGES().findIndex(([id]) => id === run.stage);
  const findings = run.findings ?? [];
  const threats = run.threat_model?.threats ?? [];
  const dynamic = findings.filter((f) => f.state === "validated_dynamic").length;
  const events = run.events ?? [];
  return (
    <>
      <div className={`run-banner ${run.mode}`}>
        <div>
          <span className="banner-icon">
            <Icon name={run.mode === "demo" ? "chip" : "lock"} size={20} />
          </span>
          <div>
            <strong>
              {run.mode === "demo"
                ? t("合成示範 · 不是實際安全評估", "Synthetic demo · not a real security assessment")
                : t("實際評估 · 僅在設定範圍內執行", "Live assessment · runs only within the configured scope")}
            </strong>
            <p>
              {run.mode === "demo"
                ? t(
                    "結果來自本地合成情境；沒有呼叫真實 LLM，也不代表任何模型的偵測能力。",
                    "Results come from a local synthetic scenario; no real LLM was called, and nothing here reflects any model's detection ability.",
                  )
                : run.manifest.data_policy === "local_only"
                  ? t(
                      "模型請求限本地端點；測試僅前往已設定的隔離環境。",
                      "Model requests stay on local endpoints; tests go only to the configured isolated environment.",
                    )
                  : t(
                      "已允許雲端模型；程式內容可能送往你明確允許的模型端點。",
                      "Cloud models are allowed; code may be sent to the model endpoints you explicitly allowed.",
                    )}
            </p>
          </div>
        </div>
        <Badge value={run.status} />
      </div>
      <div className="run-toolbar">
        <div className="run-meta">
          <span>
            <Icon name="file" size={14} />
            <code>{short(run.id)}</code>
          </span>
          <span>
            {t("建立於", "Created")} {date(run.created_at)}
          </span>
          {run.manifest.deployment_id && (
            <span>
              {t("部署", "Deployment")} <code>{run.manifest.deployment_id}</code>
            </span>
          )}
        </div>
        <div className="toolbar-actions">
          <RetestControl key={run.id} run={run} onCreated={onCreated} />
          {run.status === "created" && (
            <button className="button primary small" disabled={!!busy} onClick={() => void action("start")}>
              <Icon name="play" size={14} />
              {t("啟動", "Start")}
            </button>
          )}
          {run.status === "awaiting_approval" && (
            <button
              className="button primary small"
              disabled={!!busy}
              title={t(
                "模型設計的案例要經你核准後才會送往目標",
                "Model-designed cases go to the target only after you approve them",
              )}
              onClick={() =>
                void action("approve-cases", {
                  oracleChecked: oracleChecked.filter((id) =>
                    run.cases.some((c) => c.id === id && c.designed_by === "model"),
                  ),
                })
              }
            >
              <Icon name="check" size={14} />
              {t("核准案例並執行", "Approve cases and run")}
            </button>
          )}
          {run.status === "awaiting_approval" && (
            <button
              className="button secondary small"
              disabled={!!busy}
              title={t(
                "不核准這組案例；沒有任何請求送出，日後仍可恢復重新審視",
                "Decline these cases; nothing is sent, and a resume brings them back for review",
              )}
              onClick={() => void action("cancel")}
            >
              <Icon name="stop" size={14} />
              {t("退回案例", "Decline cases")}
            </button>
          )}
          {["running", "cancelling"].includes(run.status) && (
            <button
              className="button danger small"
              disabled={!!busy || run.status === "cancelling"}
              onClick={() => void action("cancel")}
            >
              <Icon name="stop" size={14} />
              {run.status === "cancelling" ? t("停止中", "Stopping") : t("停止執行", "Stop run")}
            </button>
          )}
          {run.status === "cancelling" && run.workers_pending_cleanup && (
            <button className="button secondary small" disabled={!!busy} onClick={() => void action("reconcile")}>
              <Icon name="check" size={14} />
              {t("確認已清理", "Confirm cleanup")}
            </button>
          )}
          {["cancelled", "incomplete", "failed", "blocked"].includes(run.status) &&
            (resumable(run) ? (
              <button className="button secondary small" disabled={!!busy} onClick={() => void action("resume")}>
                <Icon name="refresh" size={14} />
                {t("嘗試恢復", "Try to resume")}
              </button>
            ) : (
              <span
                className="resume-note"
                title={t(
                  "有未確認的副作用、清理、用量或部署變更；請重設環境後建立新的執行",
                  "There are unconfirmed side effects, cleanup, usage or deployment changes; reset the environment and create a new run",
                )}
              >
                {t("需建立新的執行", "Needs a new run")}
              </span>
            ))}
          <ReportMenu run={run} />
          {!["running", "cancelling"].includes(run.status) && (
            <button className="button danger small" disabled={!!busy} onClick={() => void action("delete")}>
              {t("刪除", "Delete")}
            </button>
          )}
        </div>
      </div>
      <section className="stage-panel" aria-label={t("評估階段", "Assessment stages")}>
        <div className="stage-top">
          <span className="eyebrow">ASSESSMENT PIPELINE</span>
          <span>
            {Math.max(0, stageIndex) + 1} / {STAGES().length} {t("階段", "stages")}
          </span>
        </div>
        <ol className="stage-list">
          {STAGES().map(([id, label], i) => {
            const done =
              i < stageIndex ||
              ((summary?.workflow === "finished" || run.status === "completed") &&
                i === stageIndex &&
                id === "complete");
            return (
              <li
                key={id}
                className={`${done ? "done" : ""} ${i === stageIndex ? "current" : ""}`}
                aria-current={i === stageIndex ? "step" : undefined}
              >
                <span className="stage-circle">
                  {done ? <Icon name="check" size={14} /> : String(i + 1).padStart(2, "0")}
                </span>
                <span>{label}</span>
              </li>
            );
          })}
        </ol>
      </section>
      <div className="metrics-grid">
        <Metric
          title={t("安全發現", "Security findings")}
          value={findings.length}
          note={t(`${dynamic} 項具動態驗證`, `${dynamic} dynamically verified`)}
          icon="shield"
        />
        <Metric
          title={t("威脅情境", "Threat scenarios")}
          value={threats.length}
          note={t(`${run.threat_model?.assets?.length ?? 0} 項資產`, `${run.threat_model?.assets?.length ?? 0} assets`)}
          icon="link"
        />
        <Metric
          title={t("測試案例", "Test cases")}
          value={run.cases?.length ?? 0}
          note={t(`${run.executions?.length ?? 0} 筆執行紀錄`, `${run.executions?.length ?? 0} execution records`)}
          icon="code"
        />
        <Metric
          title={t("驗證缺口", "Verification gaps")}
          value={run.gaps?.length ?? 0}
          note={
            summary
              ? [
                  summary.coverage === "complete"
                    ? t("涵蓋完整", "Complete coverage")
                    : summary.coverage === "partial"
                      ? t("部分涵蓋", "Partial coverage")
                      : t("尚未驗證", "Unverified"),
                  t(`未決案例 ${summary.unresolved_count}`, `Unresolved cases ${summary.unresolved_count}`),
                ].join(" · ")
              : t("未驗證項目明確保留", "Unverified items are kept explicitly")
          }
          icon="alert"
          warn={!!run.gaps?.length || summary?.coverage === "partial"}
        />
      </div>
      {(() => {
        const tabs = [
          ["overview", t("總覽與模型", "Overview and models")],
          ["trace", t("威脅與測試", "Threats and tests")],
          ["findings", t(`發現 (${findings.length})`, `Findings (${findings.length})`)],
          ["evidence", t("執行與證據", "Executions and evidence")],
          ["activity", t("執行紀錄", "Activity log")],
        ];
        const ids = tabs.map(([id]) => id);
        // Arrow keys, Home and End move between tabs; only the selected tab is in the Tab order.
        return (
          <div
            className="tabs"
            role="tablist"
            aria-label={t("評估內容", "Assessment content")}
            onKeyDown={(e) => {
              const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
              const next =
                e.key === "Home"
                  ? ids[0]
                  : e.key === "End"
                    ? ids[ids.length - 1]
                    : step
                      ? ids[(ids.indexOf(tab) + step + ids.length) % ids.length]
                      : "";
              if (next) {
                e.preventDefault();
                setTab(next);
                document.getElementById(`tab-${next}`)?.focus();
              }
            }}
          >
            {tabs.map(([id, label]) => (
              <button
                id={`tab-${id}`}
                role="tab"
                aria-selected={tab === id}
                tabIndex={tab === id ? 0 : -1}
                aria-controls="tab-panel"
                key={id}
                className={tab === id ? "active" : ""}
                onClick={() => setTab(id)}
              >
                {label}
              </button>
            ))}
          </div>
        );
      })()}
      <div id="tab-panel" role="tabpanel" aria-labelledby={`tab-${tab}`}>
        {tab === "overview" && (
          <div className="detail-columns">
            <div>
              <Panel title={t("獨立審查小組", "Independent review panel")} eyebrow="MODEL ATTRIBUTION">
                <div className="agent-list">
                  {run.manifest.models.map((model, i) => {
                    const review = run.reviews?.find((r) => r.agent_id === model.id);
                    return (
                      <div className="agent-row" key={model.id}>
                        <span className={`agent-avatar a${i}`}>
                          <Icon name={i === 0 ? "shield" : "chip"} size={21} />
                        </span>
                        <div className="agent-info">
                          <strong>
                            {ROLE_LABELS[model.role]}
                            <code>{model.id}</code>
                          </strong>
                          <span>
                            {model.provider === "demo" ? t("合成示範", "Synthetic demo") : PROVIDERS[model.provider]} ·{" "}
                            {model.model_id || t("未設定", "Not set")}
                          </span>
                          <small>
                            {t("模型家族", "Model family")} {model.family || t("未設定", "Not set")}
                            {review?.input_hash
                              ? t(` · 輸入 ${short(review.input_hash)}`, ` · input ${short(review.input_hash)}`)
                              : ""}
                          </small>
                        </div>
                        <div className="agent-result">
                          {review ? (
                            <>
                              <Badge value={review.status} />
                              <small>
                                {review.findings.length} {t("項候選", "candidates")}
                                {review.simulated ? t(" · 合成", " · synthetic") : ""}
                                {review.answered_by
                                  ? t(
                                      ` · 由備援 ${review.answered_by} 代答`,
                                      ` · answered by fallback ${review.answered_by}`,
                                    )
                                  : ""}
                                {review.commander_focus === false && !review.simulated
                                  ? t(" · 未看 commander 的 focus", " · read none of the commander's focus")
                                  : ""}
                              </small>
                            </>
                          ) : (
                            <span className="muted">
                              {model.role === "commander"
                                ? t("協調流程", "Coordinates the flow")
                                : model.role === "fallback"
                                  ? t(
                                      `代替 ${(model.fallback_for ?? []).join("、")}`,
                                      `Stands in for ${(model.fallback_for ?? []).join(", ")}`,
                                    )
                                  : t("尚無審查結果", "No review result yet")}
                            </span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
                <div className="panel-footnote">
                  {t(
                    "初審先封存，再進行證據仲裁。模型同意的數量不等於漏洞成立。",
                    "Initial reviews are sealed before evidence adjudication. How many models agree does not establish a vulnerability.",
                  )}
                </div>
              </Panel>
              <Panel title={t("評估範圍", "Assessment scope")} eyebrow="IMMUTABLE CONTEXT">
                <dl className="context-list">
                  <dt>{t("來源", "Source")}</dt>
                  <dd>{run.manifest.source_path || t("本地合成 fixture", "Local synthetic fixture")}</dd>
                  <dt>{t("目標", "Target")}</dt>
                  <dd>{run.manifest.target_url || t("示範不對外連線", "The demo makes no outbound connections")}</dd>
                  <dt>{t("來源摘要", "Source digest")}</dt>
                  <dd>
                    <code>{run.threat_model?.source_digest || t("尚未建立", "Not created yet")}</code>
                  </dd>
                  <dt>{t("威脅模型摘要", "Threat model digest")}</dt>
                  <dd>
                    <code>{run.threat_model?.hash || t("尚未建立", "Not created yet")}</code>
                  </dd>
                  <dt>{t("資料政策", "Data policy")}</dt>
                  <dd>
                    {run.manifest.data_policy === "local_only"
                      ? t("僅本地模型", "Local models only")
                      : t("允許指定雲端模型", "Named cloud models allowed")}
                  </dd>
                  <dt>{t("備註", "Notes")}</dt>
                  <dd>{run.manifest.notes || "—"}</dd>
                </dl>
              </Panel>
            </div>
            <div>
              <Panel title={t("資源使用量", "Resource usage")} eyebrow="RUN BUDGET">
                <Usage
                  label={t("目標請求", "Target requests")}
                  used={run.usage?.requests}
                  max={run.manifest.budget.max_requests}
                />
                <Usage
                  label={t("模型呼叫", "Model calls")}
                  used={run.usage?.model_calls}
                  max={run.manifest.budget.max_model_calls}
                />
                <Usage label="Tokens" used={run.usage?.tokens} max={run.manifest.budget.max_tokens} />
                <div className="budget-time">
                  <Icon name="pulse" size={15} />
                  {t("時間上限", "Time limit")} {formatNumber(run.manifest.budget.max_seconds)} {t("秒", "s")}
                </div>
              </Panel>
              <Panel title={t("驗證缺口", "Verification gaps")} eyebrow="KNOWN UNKNOWNS">
                {run.gaps?.length ? (
                  <div className="gaps-list">
                    {run.gaps.map((gap, i) => (
                      <div className="gap" key={i}>
                        <Icon name="alert" size={16} />
                        <SafeText value={say(gap)} />
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="panel-copy">
                    {t(
                      "目前沒有已記錄的缺口。這不代表評估已完成，也不表示系統沒有風險。",
                      "No gaps recorded yet. This does not mean the assessment is complete, nor that the system has no risk.",
                    )}
                  </p>
                )}
              </Panel>
              {run.limitations?.length ? (
                <Panel title={t("能力限制", "Capability limits")}>
                  <div className="gaps-list">
                    {run.limitations.map((item, i) => (
                      <div className="gap" key={i}>
                        <Icon name="lock" size={16} />
                        <SafeText value={say(item)} />
                      </div>
                    ))}
                  </div>
                </Panel>
              ) : null}
              {run.error != null && (
                <Panel title={t("執行問題", "Execution problems")}>
                  <SafeText value={typeof run.error === "string" ? say(run.error) : run.error} />
                </Panel>
              )}
            </div>
          </div>
        )}
        {tab === "trace" && (
          <>
            <div className="section-intro">
              <Icon name="link" />
              <div>
                <h2>{t("從安全條件，追到實際觀測", "From security conditions to actual observations")}</h2>
                <p>
                  {t(
                    "每項威脅對應案例與結果；尚未執行或缺少必要觀測時，保留未確認狀態。",
                    "Each threat maps to its cases and results; anything not yet run or missing a required observation stays unconfirmed.",
                  )}
                </p>
              </div>
            </div>
            {threats.length ? (
              threats.map((threat) => (
                <article className="threat-card" key={threat.id}>
                  <div className="threat-header">
                    <div className="trace-id">{threat.id}</div>
                    <div>
                      <h3>{say(threat.title)}</h3>
                      <span className="muted">
                        {say(threat.category)} · {threat.requirement_id}
                      </span>
                    </div>
                    <Badge value={threat.testability === "blocked" ? "blocked" : "info"}>
                      {threat.testability === "blocked"
                        ? t("尚不可自動驗證", "Not automatically verifiable yet")
                        : t("可自動驗證", "Automatically verifiable")}
                    </Badge>
                  </div>
                  <div className="invariant">
                    <span>{t("應維持的安全條件", "Security condition that must hold")}</span>
                    <p>{say(threat.invariant)}</p>
                  </div>
                  {threat.blocked_reason && <p className="inline-warning">{say(threat.blocked_reason)}</p>}
                  <div className="trace-cases">
                    {run.cases
                      .filter((c) => c.threat_ids.includes(threat.id))
                      .map((c) => (
                        <CaseCard
                          key={c.id}
                          testCase={c}
                          executions={run.executions.filter((e) => e.case_id === c.id)}
                          oracleCheck={oracleCheck(c)}
                        />
                      ))}
                    {!run.cases.some((c) => c.threat_ids.includes(threat.id)) && (
                      <div className="trace-empty">{t("尚無對應案例", "No matching case yet")}</div>
                    )}
                  </div>
                  <details className="text-details">
                    <summary>{t("檢視資產、假設與控制證據", "View assets, assumptions and control evidence")}</summary>
                    <SafeText
                      value={{
                        asset_ids: threat.asset_ids,
                        preconditions: threat.preconditions,
                        assumptions: threat.assumptions,
                        control_evidence: threat.control_evidence,
                        impact: threat.impact,
                      }}
                    />
                  </details>
                </article>
              ))
            ) : (
              <Empty title={t("威脅模型尚未建立", "No threat model yet")}>
                {t(
                  "完成白箱審查與仲裁後，系統才會建立威脅模型並設計測試。",
                  "The threat model and tests are designed only after white-box review and adjudication finish.",
                )}
              </Empty>
            )}
            {run.cases
              .filter((c) => !c.threat_ids.some((id) => threats.some((t) => t.id === id)))
              .map((c) => (
                <CaseCard
                  key={c.id}
                  testCase={c}
                  executions={run.executions.filter((e) => e.case_id === c.id)}
                  oracleCheck={oracleCheck(c)}
                />
              ))}
          </>
        )}
        {tab === "trace" && <TraceRegister run={run} />}
        {tab === "findings" && (
          <Findings
            run={run}
            onEvidence={(id) => {
              setFocusEvidence(id);
              setTab("evidence");
            }}
            onUpdated={onUpdated}
          />
        )}
        {tab === "evidence" && (
          <>
            <div className="notice subtle">
              <Icon name="lock" />
              <p>
                {t(
                  "證據以純文字顯示，不執行目標回傳的 HTML 或腳本。Trace 是額外觀測，不等同已發生的外部工具副作用。",
                  "Evidence is shown as plain text; HTML or scripts returned by the target never run. A trace is an extra observation, not proof that an external tool side effect happened.",
                )}
              </p>
            </div>
            {run.executions?.length ? (
              run.executions.map((ex, i) => {
                const result = executionResult(ex);
                return (
                  <article className="execution-card" key={String(ex.id ?? i)}>
                    <div className="execution-header">
                      <div>
                        <span className="eyebrow">EXECUTION {String(i + 1).padStart(2, "0")}</span>
                        <h3>{String(ex.case_id ?? ex.id ?? t("未記錄案例識別", "Case ID not recorded"))}</h3>
                      </div>
                      <Badge value={String(result.status ?? "inconclusive")} />
                    </div>
                    <p>{say(result.reason ?? t("未提供判定說明", "No verdict explanation provided"))}</p>
                    <div className="execution-meta">
                      <span>
                        {result.requests == null
                          ? t(
                              "請求次數未知（結果不明，未確認是否已送達）",
                              "Request count unknown (outcome unknown; delivery not confirmed)",
                            )
                          : t(
                              `${formatNumber(Number(result.requests))} 次請求`,
                              `${formatNumber(Number(result.requests))} requests`,
                            )}
                      </span>
                      <span>
                        {String(
                          ex.observation_mode ??
                            run.cases.find((c) => c.id === ex.case_id)?.observation_mode ??
                            t("未記錄觀測模式", "Observation mode not recorded"),
                        )}
                      </span>
                    </div>
                    <details className="text-details">
                      <summary>{t("觀測紀錄", "Observations")}</summary>
                      <SafeText value={result.observations ?? []} />
                    </details>
                    <details className="text-details">
                      <summary>{t("原始證據與關聯識別", "Raw evidence and linked IDs")}</summary>
                      <SafeText value={ex} />
                    </details>
                  </article>
                );
              })
            ) : (
              <Empty title={t("尚無動態執行證據", "No dynamic execution evidence yet")}>
                {t(
                  "威脅模型與測試案例通過閘門後，才會對設定的目標進行驗證。",
                  "The configured target is tested only after the threat model and test cases pass their gates.",
                )}
              </Empty>
            )}
          </>
        )}
        {tab === "evidence" && <EvidenceBrowser key={run.id} run={run} focusId={focusEvidence} />}
        {tab === "activity" && (
          <Panel
            title={t("完整執行紀錄", "Full activity log")}
            eyebrow="AUDIT TRAIL"
            action={
              <span className="muted">
                {events.length} {t("筆事件", "events")}
              </span>
            }
          >
            {events.length ? (
              <ol className="event-list">
                {events.map((e, i) => (
                  <li key={`${e.seq}-${i}`} className={e.level}>
                    <time>{date(e.at)}</time>
                    <span className="event-dot" />
                    <div>
                      <div className="event-label">
                        <strong>{STAGES().find(([id]) => id === e.stage)?.[1] ?? e.stage}</strong>
                        {e.agent_id && <code>{e.agent_id}</code>}
                        <small>#{e.seq}</small>
                      </div>
                      <p>{say(e.message)}</p>
                    </div>
                  </li>
                ))}
              </ol>
            ) : (
              <Empty title={t("等待第一筆事件", "Waiting for the first event")}>
                {t("啟動評估後，進度會自動更新。", "Progress updates automatically once the assessment starts.")}
              </Empty>
            )}
          </Panel>
        )}
      </div>
    </>
  );
}
function CaseCard({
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
function Findings({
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
  // Mirror the backend's refutation rules client-side: a refutation needs a cited
  // pass, and no execution testing these threats may have observed a violation.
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

function EvidenceBrowser({ run, focusId }: { run: Run; focusId: string }) {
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
    if (focusId && known) {
      void load(focusId);
      window.setTimeout(
        () => document.getElementById(`artifact-${focusId}`)?.scrollIntoView({ behavior: "smooth", block: "center" }),
        80,
      );
    }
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
