import { useState } from "react";
import { TraceRegister, RetestControl, ROLE_LABELS } from "./extensions";
import { t } from "./i18n";
import { say } from "./messages";
import { CaseCard, EvidenceBrowser, Findings, ReportMenu } from "./run-detail-panels";
import type { Run, TestCase } from "./types";
import {
  Badge,
  Empty,
  Icon,
  Metric,
  Panel,
  SafeText,
  Usage,
  PROVIDERS,
  STAGES,
  date,
  executionResult,
  formatNumber,
  short,
} from "./ui";

// The selected run: banner, actions, stage pipeline, metrics and the five tabs (overview, trace, findings, evidence, activity).
// Mirrors the backend's resume refusals, so the console never offers a resume that cannot succeed.
const resumable = (run: Run) =>
  !run.workers_pending_cleanup &&
  !run.usage_unknown &&
  !run.deployment_changed &&
  !run.executions.some((e) => e.status === "outcome_unknown" || e.target_state_confirmed === false);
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
