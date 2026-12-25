import { useEffect, useRef, useState, type ReactNode } from "react";
import "./extensions.css";
import { api } from "./api";
import { labels, t } from "./i18n";
import { say } from "./messages";
import type { CatalogData, ModelProfile, ProjectSetting, Run, RunExtensions, RunInput } from "./types";

export const ROLE_LABELS: Record<ModelProfile["role"], string> = labels<ModelProfile["role"]>({
  commander: ["指揮官", "Commander"],
  reviewer: ["獨立審查員", "Independent reviewer"],
  architecture_mapper: ["架構分析員", "Architecture mapper"],
  challenger: ["反證審查員", "Challenger"],
  threat_modeler: ["威脅建模員", "Threat modeler"],
  test_designer: ["測試設計員", "Test designer"],
  reporter: ["報告整理員", "Reporter"],
  fallback: ["備援模型", "Fallback model"],
});
export const defaultExtensions = (): RunExtensions => ({
  requirements: [],
  runtime_profile: "default",
  fixture_profile: null,
  static_tools: ["semgrep", "osv", "gitleaks"],
  deployment_header: null,
});
const safe = (value: unknown) => JSON.stringify(value, null, 2);
const errorText = (error: unknown) => (error instanceof Error ? error.message : String(error));
function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}
function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="panel">
      <div className="panel-heading">
        <h2>{title}</h2>
      </div>
      {children}
    </section>
  );
}

export function ProjectControls({
  configuration,
  onLoad,
}: {
  configuration: () => RunInput;
  onLoad: (input: RunInput) => void;
}) {
  const [projects, setProjects] = useState<ProjectSetting[]>([]);
  const [selected, setSelected] = useState("");
  const [id, setId] = useState("my-project");
  const [name, setName] = useState(t("我的安全專案", "My security project"));
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    void api<{ projects: ProjectSetting[] }>("/projects")
      .then((result) => setProjects(result.projects))
      .catch((error) => setMessage(errorText(error)));
  }, []);
  async function save() {
    setBusy(true);
    setMessage("");
    try {
      if (!/^[A-Za-z0-9_-]{1,80}$/.test(id))
        throw new Error(
          t(
            "專案識別只使用英文、數字、底線或連字號。",
            "Project IDs use only letters, digits, underscores or hyphens.",
          ),
        );
      const project = await api<ProjectSetting>(
        `/projects/${encodeURIComponent(id)}`,
        { id, name, configuration: configuration() },
        "PUT",
      );
      setProjects((previous) => [project, ...previous.filter((p) => p.id !== project.id)]);
      setSelected(id);
      setMessage(t("專案設定已保存在本機。", "Project settings saved on this machine."));
    } catch (error) {
      setMessage(errorText(error));
    } finally {
      setBusy(false);
    }
  }
  function load() {
    const project = projects.find((p) => p.id === selected);
    if (!project) return;
    onLoad(project.configuration);
    setId(project.id);
    setName(project.name);
    setMessage(t("已載入專案設定，尚未建立評估。", "Project settings loaded; no assessment created yet."));
  }
  return (
    <Card title={t("專案設定", "Project settings")}>
      <p className="panel-copy">
        {t(
          "保留目標、模型及預算，之後可載入再評估。設定只保存憑證的環境變數名稱。",
          "Keep the target, models and budget to load and assess again later. Only the credentials' environment variable names are saved.",
        )}
      </p>
      <div className="form-grid">
        <Field label={t("已保存的專案", "Saved projects")}>
          <select value={selected} onChange={(e) => setSelected(e.target.value)}>
            <option value="">{t("選擇本機專案", "Choose a local project")}</option>
            {projects.map((p) => (
              <option value={p.id} key={p.id}>
                {p.name} · {p.id}
              </option>
            ))}
          </select>
        </Field>
        <div className="workspace-actions">
          <button type="button" className="button secondary small" disabled={!selected || busy} onClick={load}>
            {t("載入專案", "Load project")}
          </button>
        </div>
        <Field label={t("專案識別", "Project ID")}>
          <input value={id} onChange={(e) => setId(e.target.value)} placeholder="my-project" />
        </Field>
        <Field label={t("專案名稱", "Project name")}>
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={160} />
        </Field>
      </div>
      <button
        type="button"
        className="button secondary small"
        disabled={busy || !name.trim()}
        onClick={() => void save()}
      >
        {busy ? t("保存中…", "Saving…") : t("保存目前專案設定", "Save current project settings")}
      </button>
      {message && (
        <p className="field-hint workspace-message" role="status">
          {message}
        </p>
      )}
    </Card>
  );
}

// Every agent's preset picker shows the same list, so one request serves all of them until a preset is saved.
let presetRequest: Promise<{ models: ModelProfile[] }> | null = null;
export function clearModelPresetCache() {
  presetRequest = null;
}
function loadPresets() {
  presetRequest ??= api<{ models: ModelProfile[] }>("/models").catch((error) => {
    presetRequest = null;
    throw error;
  });
  return presetRequest;
}

export function ModelPresetControls({
  model,
  onLoad,
}: {
  model: ModelProfile;
  onLoad: (profile: ModelProfile) => void;
}) {
  const [presets, setPresets] = useState<ModelProfile[]>([]);
  const [chosen, setChosen] = useState("");
  const [name, setName] = useState(model.id + "-preset");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    void loadPresets()
      .then((result) => setPresets(result.models))
      .catch((error) => setMessage(errorText(error)));
  }, []);
  async function save() {
    setBusy(true);
    try {
      if (!model.model_id.trim() || !model.family.trim())
        throw new Error(
          t(
            "請先設定模型 ID 與模型家族，再保存為範本。",
            "Set the model ID and model family before saving a template.",
          ),
        );
      if (!/^[A-Za-z0-9_-]{1,80}$/.test(name))
        throw new Error(
          t(
            "範本識別只使用英文、數字、底線或連字號。",
            "Template IDs use only letters, digits, underscores or hyphens.",
          ),
        );
      const saved = await api<ModelProfile>(`/models/${encodeURIComponent(name)}`, { ...model, id: name }, "PUT");
      presetRequest = null;
      setPresets((previous) => [saved, ...previous.filter((p) => p.id !== saved.id)]);
      setChosen(saved.id);
      setMessage(
        t(
          "模型設定已保存；這不代表連線或效果已驗證。",
          "Model settings saved; this does not mean the connection or quality was verified.",
        ),
      );
    } catch (error) {
      setMessage(errorText(error));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="preset-controls">
      <div className="form-grid">
        <Field label={t("模型設定範本", "Model settings template")}>
          <select value={chosen} onChange={(e) => setChosen(e.target.value)}>
            <option value="">{t("選擇已保存模型", "Choose a saved model")}</option>
            {presets.map((p) => (
              <option value={p.id} key={p.id}>
                {p.id} · {p.model_id}
              </option>
            ))}
          </select>
        </Field>
        <div className="workspace-actions">
          <button
            type="button"
            className="button secondary small"
            disabled={!chosen}
            onClick={() => {
              const selected = presets.find((p) => p.id === chosen);
              if (selected) {
                onLoad({ ...selected, id: model.id, role: model.role });
                setMessage(
                  t(
                    "已載入模型；原本的資料政策與授權範圍保持有效。",
                    "Model loaded; the existing data policy and authorized scope still apply.",
                  ),
                );
              }
            }}
          >
            {t("載入模型設定", "Load model settings")}
          </button>
        </div>
        <Field label={t("模型範本識別", "Model template ID")}>
          <input value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <div className="workspace-actions">
          <button type="button" className="button secondary small" disabled={busy} onClick={() => void save()}>
            {t("保存模型設定", "Save model settings")}
          </button>
        </div>
      </div>
      {message && (
        <p className="field-hint" role="status">
          {message}
        </p>
      )}
    </div>
  );
}

export function ExecutionSettings({
  value,
  onChange,
  disabled,
}: {
  value: RunExtensions;
  onChange: (v: RunExtensions) => void;
  disabled: boolean;
}) {
  const [catalog, setCatalog] = useState<CatalogData | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    void api<CatalogData>("/catalogs")
      .then(setCatalog)
      .catch((e) => setError(errorText(e)));
  }, []);
  const update = (patch: Partial<RunExtensions>) => onChange({ ...value, ...patch });
  return (
    <Card title={t("執行環境與安全需求", "Runtime and security requirements")}>
      <fieldset disabled={disabled}>
        <div className="form-grid">
          <Field label={t("執行環境設定名稱", "Runtime profile name")}>
            <input
              value={value.runtime_profile}
              onChange={(e) => update({ runtime_profile: e.target.value })}
              placeholder="default"
            />
          </Field>
          <Field label={t("測試 fixture 設定名稱（可選）", "Test fixture profile name (optional)")}>
            <input
              value={value.fixture_profile ?? ""}
              onChange={(e) => update({ fixture_profile: e.target.value || null })}
              placeholder="isolated-staging"
            />
          </Field>
          <Field label={t("部署識別 Header（可選）", "Deployment ID header (optional)")}>
            <input
              value={value.deployment_header ?? ""}
              onChange={(e) => update({ deployment_header: e.target.value || null })}
              placeholder="X-Deployment-Id"
            />
          </Field>
        </div>
        <p className="field-hint">
          {t(
            "名稱對應後端已配置的可信執行環境；填入名稱不會自動安裝或啟用隔離工具。",
            "The name refers to a trusted runtime configured in the backend; entering a name does not install or enable isolation tools.",
          )}
        </p>
        <div className="check-options" role="group" aria-label={t("靜態分析工具", "Static analysis tools")}>
          {(["semgrep", "osv", "gitleaks"] as const).map((tool) => (
            <label key={tool}>
              <input
                type="checkbox"
                checked={value.static_tools.includes(tool)}
                onChange={(e) =>
                  update({
                    static_tools: e.target.checked
                      ? [...value.static_tools, tool]
                      : value.static_tools.filter((t) => t !== tool),
                  })
                }
              />
              {tool}
            </label>
          ))}
        </div>
        <p className="field-hint">
          {t(
            "工具缺少可信環境或版本 pin 時，後端會保留缺口，不會冒充掃描成功。",
            "When a tool lacks a trusted runtime or pinned version, the backend keeps a gap instead of reporting a successful scan.",
          )}
        </p>
      </fieldset>
      <div className="summary-divider" />
      <div className="extension-title">
        <h3>{t("應維持的安全條件", "Security conditions that must hold")}</h3>
        <button
          type="button"
          className="button secondary small"
          onClick={() =>
            update({
              requirements: [
                ...value.requirements,
                {
                  id: `REQ-USER-${value.requirements.length + 1}`,
                  statement: "",
                  threat_ids: [],
                  source_kind: "operator",
                  source: "本地操作員提供",
                  standard_ids: [],
                },
              ],
            })
          }
        >
          {t("新增安全需求", "Add security requirement")}
        </button>
      </div>
      {!value.requirements.length && (
        <p className="panel-copy">
          {t(
            "可以先寫下不能被破壞的條件，例如不同租戶不能存取彼此資料，再選擇對應標準。",
            "Start by writing a condition that must not break, such as tenants not accessing each other's data, then choose the matching standards.",
          )}
        </p>
      )}
      {value.requirements.map((requirement, index) => (
        <div className="requirement-editor" key={index}>
          <div className="extension-title">
            <strong>
              {t("需求", "Requirement")} {index + 1}
            </strong>
            <button
              type="button"
              className="button secondary small"
              onClick={() => update({ requirements: value.requirements.filter((_, i) => i !== index) })}
            >
              {t("移除需求", "Remove requirement")}
            </button>
          </div>
          <Field label={t("安全需求識別", "Security requirement ID")}>
            <input
              value={requirement.id}
              onChange={(e) =>
                update({
                  requirements: value.requirements.map((r, i) => (i === index ? { ...r, id: e.target.value } : r)),
                })
              }
            />
          </Field>
          <Field label={t("安全條件", "Security condition")}>
            <textarea
              rows={2}
              value={requirement.statement}
              onChange={(e) =>
                update({
                  requirements: value.requirements.map((r, i) =>
                    i === index ? { ...r, statement: e.target.value } : r,
                  ),
                })
              }
              placeholder={t(
                "只有同一租戶且具有權限的使用者能讀取紀錄。",
                "Only users in the same tenant with permission can read the record.",
              )}
            />
          </Field>
          <Field label={t("對應官方標準", "Matching official standards")}>
            <select
              value=""
              disabled={!catalog}
              onChange={(e) => {
                if (e.target.value && !requirement.standard_ids.includes(e.target.value))
                  update({
                    requirements: value.requirements.map((r, i) =>
                      i === index ? { ...r, standard_ids: [...r.standard_ids, e.target.value] } : r,
                    ),
                  });
              }}
            >
              <option value="">
                {catalog
                  ? t("選擇經核對的版本化 ID", "Choose a verified, versioned ID")
                  : t("載入官方目錄中…", "Loading the official catalog…")}
              </option>
              {catalog?.entries.map((entry) => (
                <option value={entry.id} key={entry.id}>
                  {entry.id} · {entry.title.slice(0, 65)}
                </option>
              ))}
            </select>
          </Field>
          <div className="standard-chips">
            {requirement.standard_ids.map((id) => (
              <button
                type="button"
                key={id}
                aria-label={t(`移除標準 ${id}`, `Remove standard ${id}`)}
                onClick={() =>
                  update({
                    requirements: value.requirements.map((r, i) =>
                      i === index ? { ...r, standard_ids: r.standard_ids.filter((v) => v !== id) } : r,
                    ),
                  })
                }
              >
                {id}
                <span aria-hidden="true"> ×</span>
              </button>
            ))}
          </div>
        </div>
      ))}
      {error && (
        <p className="inline-warning">
          {t("標準目錄暫時無法載入：", "The standards catalog could not be loaded:")}
          {error}
        </p>
      )}
      {catalog && (
        <details className="text-details">
          <summary>{t("標準版本與來源品質", "Standard versions and source quality")}</summary>
          <p className="field-hint">
            {t("目錄包含", "The catalog holds")} {catalog.entries.length}{" "}
            {t("個 ID；這不代表每一項都已實作自動測試。", "IDs; this does not mean every one has an automated test.")}
          </p>
          {catalog.manifest.collections.map((collection) => (
            <div className="catalog-note" key={collection.standard}>
              <strong>
                {collection.standard} {collection.version} · {collection.count} {t("項", "entries")}
              </strong>
              {collection.quality_notes?.map((note, i) => (
                <p key={i}>{note}</p>
              ))}
            </div>
          ))}
        </details>
      )}
    </Card>
  );
}

export function TraceRegister({ run }: { run: Run }) {
  const [data, setData] = useState<{
    entities: { kind: string; id: string; version: string; current?: boolean; value: unknown }[];
    links: unknown[];
  } | null>(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("all");
  useEffect(() => {
    let alive = true;
    void api<{
      entities: { kind: string; id: string; version: string; current?: boolean; value: unknown }[];
      links: unknown[];
    }>(`/runs/${encodeURIComponent(run.id)}/trace`)
      .then((value) => {
        if (alive)
          setData({
            entities: Array.isArray(value?.entities) ? value.entities : [],
            links: Array.isArray(value?.links) ? value.links : [],
          });
      })
      .catch((e) => {
        if (alive) setError(errorText(e));
      });
    return () => {
      alive = false;
    };
  }, [run.id, run.updated_at]);
  return (
    <Card title={t("版本與關聯紀錄", "Versions and links")}>
      <p className="panel-copy">
        {t(
          "需求、威脅、測試、執行與發現使用穩定識別與版本，保留後端記錄的關聯。",
          "Requirements, threats, tests, executions and findings use stable IDs and versions, keeping the links the backend recorded.",
        )}
      </p>
      {error && <p className="inline-warning">{error}</p>}
      {data ? (
        <>
          <div className="extension-title">
            <span>
              {data.entities.length} {t("個物件 ·", "objects ·")} {data.links.length} {t("條關聯", "links")}
            </span>
            <label className="field trace-filter">
              <span>{t("物件類型", "Object type")}</span>
              <select value={filter} onChange={(e) => setFilter(e.target.value)}>
                <option value="all">{t("全部類型", "All types")}</option>
                {[...new Set(data.entities.map((e) => e.kind))].map((kind) => (
                  <option key={kind}>{kind}</option>
                ))}
              </select>
            </label>
          </div>
          {data.entities
            .filter((e) => filter === "all" || e.kind === filter)
            .map((entity) => (
              <details className="trace-record" key={`${entity.kind}-${entity.id}-${entity.version}`}>
                <summary>
                  <span>{entity.kind}</span>
                  <code>{entity.id}</code>
                  {!entity.current && <span className="trace-superseded">{t("舊版本", "Older versions")}</span>}
                  <small>{entity.version.slice(0, 12)}</small>
                </summary>
                <pre className="safe-text">{safe(entity.value)}</pre>
              </details>
            ))}
          <details className="text-details">
            <summary>
              {t("完整關聯清單（", "Full link list (")}
              {data.links.length}
              {t("）", ")")}
            </summary>
            <pre className="safe-text">{safe(data.links)}</pre>
          </details>
        </>
      ) : (
        !error && <p className="panel-copy">{t("載入可追溯紀錄…", "Loading trace records…")}</p>
      )}
    </Card>
  );
}

export function RetestControl({ run, onCreated }: { run: Run; onCreated?: (run: Run) => void }) {
  const [open, setOpen] = useState(false);
  const dialog = useRef<HTMLElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  // A modal keeps focus inside, closes on Escape and returns focus to the button that opened it.
  useEffect(() => {
    if (!open) return;
    const node = dialog.current;
    node?.querySelector<HTMLElement>("input,button")?.focus();
    const back = opener.current;
    const keys = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setOpen(false);
        return;
      }
      if (e.key !== "Tab" || !node) return;
      const items = [...node.querySelectorAll<HTMLElement>("input:not(:disabled),button:not(:disabled)")];
      if (!items.length) return;
      const first = items[0],
        last = items[items.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", keys);
    return () => {
      document.removeEventListener("keydown", keys);
      back?.focus();
    };
  }, [open]);
  const [name, setName] = useState(run.name + t(" · 修補複測", " · remediation retest"));
  const [source, setSource] = useState(run.manifest.source_path);
  const [deployment, setDeployment] = useState("");
  const [findings, setFindings] = useState<string[]>(run.findings.map((f) => f.id));
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function create() {
    setBusy(true);
    setError("");
    try {
      const next = await api<Run>(`/runs/${encodeURIComponent(run.id)}/retest`, {
        name,
        source_path: source,
        deployment_id: deployment,
        finding_ids: findings,
      });
      setOpen(false);
      onCreated?.(next);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  if (!run.findings.length || ["created", "running", "cancelling"].includes(run.status)) return null;
  return (
    <>
      <button
        type="button"
        ref={opener}
        className="button secondary small"
        onClick={() => {
          setFindings(run.findings.map((f) => f.id));
          setOpen(true);
        }}
      >
        {t("建立修補複測", "Create remediation retest")}
      </button>
      {open && (
        <div className="modal-backdrop">
          <section
            ref={dialog}
            className="workbench-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="retest-title"
          >
            <div className="extension-title">
              <h2 id="retest-title">{t("建立修補複測", "Create remediation retest")}</h2>
              <button type="button" className="button secondary small" disabled={busy} onClick={() => setOpen(false)}>
                {t("關閉", "Close")}
              </button>
            </div>
            <p className="panel-copy">
              {t(
                "新評估會連回原始發現，保留原始證據。建立後由你另行啟動。",
                "The new assessment links back to the original findings and keeps their evidence. You start it yourself after it is created.",
              )}
            </p>
            <Field label={t("複測名稱", "Retest name")}>
              <input value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label={t("修補後程式路徑", "Patched source path")}>
              <input value={source} onChange={(e) => setSource(e.target.value)} disabled={run.mode === "demo"} />
            </Field>
            <Field label={t("修補後部署識別", "Patched deployment ID")}>
              <input
                value={deployment}
                onChange={(e) => setDeployment(e.target.value)}
                placeholder={t("例如 staging-fixed-2", "For example staging-fixed-2")}
              />
            </Field>
            <fieldset className="retest-findings">
              <legend>{t("需要複測的發現", "Findings to retest")}</legend>
              {run.findings.map((finding) => (
                <label key={finding.id}>
                  <input
                    type="checkbox"
                    checked={findings.includes(finding.id)}
                    onChange={(e) =>
                      setFindings(
                        e.target.checked ? [...findings, finding.id] : findings.filter((id) => id !== finding.id),
                      )
                    }
                  />
                  <span>
                    {say(finding.title)}
                    <small>{finding.id}</small>
                  </span>
                </label>
              ))}
            </fieldset>
            {error && (
              <p className="inline-warning" role="alert">
                {error}
              </p>
            )}
            <button
              type="button"
              className="button primary"
              disabled={busy || !name.trim() || !deployment.trim() || !findings.length}
              onClick={() => void create()}
            >
              {busy ? t("建立中…", "Creating…") : t("建立複測（暫不啟動）", "Create retest (do not start)")}
            </button>
          </section>
        </div>
      )}
    </>
  );
}
