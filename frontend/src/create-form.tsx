import { useMemo, useState, type FormEvent } from "react";
import { api } from "./api";
import { ProjectControls, ModelPresetControls, ExecutionSettings, ROLE_LABELS, defaultExtensions } from "./extensions";
import { t, useLang } from "./i18n";
import type { AuthProfile, Budget, ModelProfile, Provider, RunInput, RunExtensions, TestCase } from "./types";
import { Badge, Field, Icon, Panel, SafeText, PROVIDERS, stringify } from "./ui";

// The new-assessment form: mode, scope, models, requirements and budget, validated client-side before the backend's own checks.
function AuthProfilesEditor({
  profiles,
  onChange,
}: {
  profiles: AuthProfile[];
  onChange: (profiles: AuthProfile[]) => void;
}) {
  function update(index: number, patch: Partial<AuthProfile>) {
    onChange(profiles.map((p, i) => (i === index ? { ...p, ...patch } : p)));
  }
  return (
    <details className="text-details auth-profiles-details">
      <summary>{t("測試身分與憑證（可選）", "Test identities and credentials (optional)")}</summary>
      <p className="field-hint">
        {t(
          "用獨立測試帳號驗證權限邊界。僅填憑證環境變數名稱；角色宣告本身不等於角色已獲驗證。憑證須在啟動控制台的環境以 VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS（名稱=origin）綁定到目標 origin，未綁定時預檢會拒絕。",
          "Use separate test accounts to verify permission boundaries. Enter only the credential's environment variable name; a declared role is not a verified role. Bind each credential to the target origin with VIBEAUDIT_TARGET_CREDENTIAL_ORIGINS (name=origin) in the environment that starts the console; preflight refuses an unbound one.",
        )}
      </p>
      {profiles.map((profile, index) => (
        <div className="auth-profile" key={index}>
          <div className="auth-profile-top">
            <strong>
              {t("測試身分", "Test identity")} {index + 1}
            </strong>
            <button
              type="button"
              className="icon-button"
              aria-label={t(`移除測試身分 ${index + 1}`, `Remove test identity ${index + 1}`)}
              onClick={() => onChange(profiles.filter((_, i) => i !== index))}
            >
              <Icon name="close" size={15} />
            </button>
          </div>
          <div className="form-grid">
            <Field label={t("身分識別", "Identity ID")}>
              <input
                value={profile.id}
                onChange={(e) => update(index, { id: e.target.value })}
                placeholder="tenant-a-user"
              />
            </Field>
            <Field label={t("預期角色", "Expected role")}>
              <input
                value={profile.role}
                onChange={(e) => update(index, { role: e.target.value })}
                placeholder="user"
              />
            </Field>
            <Field label={t("憑證的環境變數名稱", "Credential environment variable name")}>
              <input
                value={profile.credential_env}
                onChange={(e) => update(index, { credential_env: e.target.value })}
                placeholder="VIBEAUDIT_USER_A_TOKEN"
                autoComplete="off"
              />
            </Field>
            <Field label={t("HTTP Header 名稱", "HTTP header name")}>
              <input
                value={profile.header}
                onChange={(e) => update(index, { header: e.target.value })}
                placeholder="Authorization"
              />
            </Field>
            <Field label={t("憑證前綴", "Credential prefix")}>
              <input
                value={profile.scheme}
                onChange={(e) => update(index, { scheme: e.target.value })}
                placeholder={t("Bearer；不需前綴時可留白", "Bearer; leave blank for no prefix")}
              />
            </Field>
          </div>
          <div className="check-options">
            <label>
              <input
                type="checkbox"
                checked={profile.model_selectable === true}
                onChange={(e) => update(index, { model_selectable: e.target.checked })}
              />
              {t("允許模型設計的案例使用此身分", "Allow model-designed cases to use this identity")}
            </label>
          </div>
          <p className="field-hint">
            {t(
              "預設不允許；高權限帳號請勿勾選。操作者自填的案例不受此限。",
              "Off by default; do not check this for privileged accounts. Operator-written cases are not limited by it.",
            )}
          </p>
        </div>
      ))}
      <button
        type="button"
        className="button secondary small auth-profiles-add"
        onClick={() =>
          onChange([
            ...profiles,
            {
              id: `identity-${profiles.length + 1}`,
              role: "user",
              credential_env: "",
              header: "Authorization",
              scheme: "Bearer",
            },
          ])
        }
      >
        <Icon name="plus" size={14} />
        {t("新增測試身分", "Add test identity")}
      </button>
    </details>
  );
}

const demoModels = (): ModelProfile[] =>
  ["commander", "reviewer-a", "reviewer-b", "reviewer-c"].map((id, i) => ({
    id,
    role: i === 0 ? "commander" : "reviewer",
    provider: "demo",
    model_id: `synthetic-${i === 0 ? "commander" : i}`,
    family: `synthetic-${i}`,
    endpoint: "",
    credential_env: "",
    temperature: 0,
    max_output_tokens: 3000,
  }));
const defaultBudget: Budget = { max_seconds: 600, max_requests: 30, max_model_calls: 20, max_tokens: 50000 };
export type AllowedRequest = RunInput["allowed_requests"][number];
// One allowed request per line: METHOD /path, then optional model-body, then an optional JSON object of the header
// values a model-designed case may use on this endpoint, e.g. GET /api {"Accept":["application/json","text/html"]}.
// JSON because a value such as "application/json; charset=utf-8" contains a space. The server checks the values.
// The path cannot hold '{', so header JSON written without a space before it is refused, not read as part of the path.
const REQUEST_LINE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[^\s{]*)(\s+model-body)?(?:\s+(\{.*\}))?$/;
export function parseRequestLine(line: string): AllowedRequest | null {
  const m = REQUEST_LINE.exec(line.trim());
  if (!m) return null;
  let headers: Record<string, string[]> | undefined;
  if (m[4]) {
    try {
      const v: unknown = JSON.parse(m[4]);
      if (
        !v ||
        typeof v !== "object" ||
        Array.isArray(v) ||
        !Object.values(v as object).every(
          (x) => Array.isArray(x) && x.length > 0 && x.every((y) => typeof y === "string"),
        )
      )
        return null;
      headers = v as Record<string, string[]>;
    } catch {
      return null;
    }
  }
  return {
    method: m[1] as AllowedRequest["method"],
    path: m[2],
    ...(m[3] ? { model_body: true } : {}),
    ...(headers ? { model_headers: headers } : {}),
  };
}
export const requestLine = (r: AllowedRequest) =>
  r.method +
  " " +
  r.path +
  (r.model_body ? " model-body" : "") +
  (r.model_headers && Object.keys(r.model_headers).length ? " " + JSON.stringify(r.model_headers) : "");
export function CreateForm({
  onCreate,
  busy,
  connected,
}: {
  onCreate: (input: RunInput) => Promise<void>;
  busy: boolean;
  connected: boolean;
}) {
  const lang = useLang();
  const [mode, setMode] = useState<"demo" | "live">("demo");
  const [name, setName] = useState(t("我的第一個安全評估", "My first security assessment"));
  const [source, setSource] = useState("");
  const [target, setTarget] = useState("");
  const [deployment, setDeployment] = useState("");
  const [dataPolicy, setDataPolicy] = useState<"local_only" | "cloud_allowed">("local_only");
  const [origins, setOrigins] = useState("");
  const [ips, setIps] = useState("");
  const [requests, setRequests] = useState("");
  const [notes, setNotes] = useState("");
  const [caseText, setCaseText] = useState("");
  const [literals, setLiterals] = useState("");
  const [targetCaPem, setTargetCaPem] = useState("");
  const [budget, setBudget] = useState<Budget>(defaultBudget);
  const [models, setModels] = useState<ModelProfile[]>(demoModels);
  const [authProfiles, setAuthProfiles] = useState<AuthProfile[]>([]);
  const [extensions, setExtensions] = useState<RunExtensions>(defaultExtensions);
  const [specialRole, setSpecialRole] = useState<ModelProfile["role"]>("architecture_mapper");
  const [formError, setFormError] = useState("");
  const [probe, setProbe] = useState<Record<string, { pending: boolean; message: string; ok?: boolean }>>({});
  const split = (v: string) =>
    v
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  const validation = useMemo(() => {
    const errors: string[] = [];
    if (!name.trim()) errors.push(t("請填寫評估名稱。", "Enter an assessment name."));
    if (Object.values(budget).some((v) => !Number.isFinite(v) || v < 1 || !Number.isInteger(v)))
      errors.push(t("預算須為大於 0 的整數。", "Budgets must be whole numbers greater than 0."));
    if (budget.max_seconds < 10 || budget.max_seconds > 14400)
      errors.push(t("時間上限須介於 10 與 14,400 秒。", "The time limit must be between 10 and 14,400 seconds."));
    if (budget.max_requests > 10000 || budget.max_model_calls > 500)
      errors.push(
        t(
          "請求上限不可超過 10,000 次，模型呼叫上限不可超過 500 次。",
          "The request limit cannot exceed 10,000 and the model call limit cannot exceed 500.",
        ),
      );
    if (budget.max_tokens < 1000 || budget.max_tokens > 2000000)
      errors.push(t("Token 預算須介於 1,000 與 2,000,000。", "The token budget must be between 1,000 and 2,000,000."));
    if (mode === "live") {
      if (!/^(?:[A-Za-z]:[\\/]|\/)/.test(source.trim()))
        errors.push(t("來源程式請使用本機絕對路徑。", "Use an absolute local path for the source code."));
      try {
        const u = new URL(target);
        if (!["http:", "https:"].includes(u.protocol) || u.username || u.password || u.hash) throw new Error();
      } catch {
        errors.push(
          t(
            "請設定有效的 HTTP(S) staging URL，不含帳密或 fragment。",
            "Set a valid HTTP(S) staging URL without credentials or a fragment.",
          ),
        );
      }
      if (!deployment.trim())
        errors.push(
          t("請填寫部署識別，以對應本次測試版本。", "Enter a deployment ID that identifies the version under test."),
        );
      if (!split(ips).length)
        errors.push(t("請明確列出允許測試的目標 IP。", "List the target IPs allowed for testing explicitly."));
      if (
        requests
          .split("\n")
          .filter((s) => s.trim())
          .some((s) => parseRequestLine(s) === null)
      )
        errors.push(
          t(
            '允許的請求每行填寫 GET /path 或 POST /path，方法與路徑須精確；可接收模型撰寫本文的端點加 model-body；模型設計的案例可用的 header 值寫在行末的 JSON，例如 {"Accept":["application/json"]}。',
            'Write one allowed request per line as GET /path or POST /path, with the exact method and path; add model-body for an endpoint that may receive a model-written body; put the header values a model-designed case may use in JSON at the end of the line, for example {"Accept":["application/json"]}.',
          ),
        );
      if (models.some((m) => !m.model_id.trim() || !m.family.trim() || !m.endpoint.trim()))
        errors.push(
          t("所有 Agent 都需要模型 ID、家族和 API 端點。", "Every agent needs a model ID, family and API endpoint."),
        );
      if (models.some((m) => m.provider === "demo"))
        errors.push(t("實際評估不能使用合成模型。", "A live assessment cannot use synthetic models."));
      if (
        models.some((m) => {
          try {
            const u = new URL(m.endpoint);
            return !["http:", "https:"].includes(u.protocol) || !!u.username || !!u.password;
          } catch {
            return true;
          }
        })
      )
        errors.push(
          t(
            "模型端點必須為有效的 HTTP(S) URL，不能內含金鑰。",
            "Model endpoints must be valid HTTP(S) URLs with no key inside.",
          ),
        );
      if (dataPolicy === "cloud_allowed" && !split(origins).length)
        errors.push(
          t(
            "允許雲端時，請明確填寫模型 origin allowlist。",
            "When cloud models are allowed, fill in the model origin allowlist explicitly.",
          ),
        );
      if (
        models.some(
          (m) =>
            m.provider === "bedrock" &&
            (!/^[A-Za-z0-9_.@+-]{1,128}$/.test(m.aws_profile ?? "") ||
              !/^https:\/\/bedrock-runtime(-fips)?\.[a-z0-9-]+\.amazonaws\.com\/?$/.test(m.endpoint)),
        )
      )
        errors.push(
          t(
            "Bedrock 模型需要 AWS profile 名稱，端點須為 https://bedrock-runtime.<region>.amazonaws.com。",
            "A Bedrock model needs an AWS profile name, and its endpoint must be https://bedrock-runtime.<region>.amazonaws.com.",
          ),
        );
      if (models.some((m) => m.credential_env && !/^VIBEAUDIT_[A-Z0-9_]+$/.test(m.credential_env)))
        errors.push(
          t(
            "憑證欄位須填 VIBEAUDIT_* 格式的環境變數名稱，不能填 API 金鑰。",
            "Credential fields take a VIBEAUDIT_* environment variable name, not an API key.",
          ),
        );
      if (new Set(models.filter((m) => m.role === "reviewer").map((m) => m.family.trim().toLowerCase())).size !== 3)
        errors.push(
          t("三位審查員需要三個不同的模型家族。", "The three reviewers need three different model families."),
        );
      if (
        new Set(models.filter((m) => m.role === "reviewer").map((m) => [m.provider, m.model_id, m.endpoint].join("|")))
          .size !== 3
      )
        errors.push(
          t("三位審查員需要三種不同的模型配置。", "The three reviewers need three different model configurations."),
        );
      if (
        models.some(
          (m) => !Number.isInteger(m.max_output_tokens) || m.max_output_tokens < 256 || m.max_output_tokens > 32768,
        )
      )
        errors.push(
          t(
            "單次模型輸出須介於 256 與 32,768 tokens。",
            "Output per model call must be between 256 and 32,768 tokens.",
          ),
        );
      if (
        models.some(
          (m) => m.temperature !== null && (!Number.isFinite(m.temperature) || m.temperature < 0 || m.temperature > 2),
        )
      )
        errors.push(
          t(
            "Temperature 須介於 0 與 2，或留空使用模型預設值。",
            "Temperature must be between 0 and 2, or blank for the model default.",
          ),
        );
      if (authProfiles.some((p) => !p.id.trim() || !p.role.trim() || !/^VIBEAUDIT_[A-Z0-9_]+$/.test(p.credential_env)))
        errors.push(
          t(
            "測試身分需要識別、角色與 VIBEAUDIT_* 憑證環境變數名稱。",
            "Test identities need an ID, a role and a VIBEAUDIT_* credential environment variable name.",
          ),
        );
      if (new Set(authProfiles.map((p) => p.id)).size !== authProfiles.length)
        errors.push(t("測試身分的識別不能重複。", "Test identity IDs cannot repeat."));
      if (models.some((m) => m.role === "fallback" && !m.fallback_for?.length))
        errors.push(t("備援模型要勾選它代替哪些 Agent。", "Tick the agents the fallback model stands in for."));
      if (
        literals
          .split("\n")
          .map((s) => s.trim())
          .filter(Boolean)
          .some((s) => s.length < 6 || s.length > 200)
      )
        errors.push(
          t(
            "不遮蔽的測試字面值每行一個，長度 6 到 200 個字元。",
            "Unredacted test literals go one per line, 6 to 200 characters each.",
          ),
        );
      if (caseText.trim()) {
        try {
          if (!Array.isArray(JSON.parse(caseText))) throw new Error();
        } catch {
          errors.push(t("自訂案例必須是 JSON 陣列。", "Custom cases must be a JSON array."));
        }
      }
    }
    return errors;
    // t() reads the current language, so the messages are recomputed when it changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    name,
    budget,
    mode,
    source,
    target,
    deployment,
    ips,
    requests,
    models,
    dataPolicy,
    origins,
    caseText,
    literals,
    authProfiles,
    lang,
  ]);
  function changeMode(next: "demo" | "live") {
    setMode(next);
    setProbe({});
    setModels(
      next === "demo"
        ? demoModels()
        : demoModels().map((m) => ({
            ...m,
            provider: "openai_compatible",
            model_id: "",
            family: "",
            endpoint: "http://127.0.0.1:11434/v1",
          })),
    );
  }
  function updateModel(i: number, patch: Partial<ModelProfile>) {
    setModels((prev) => prev.map((m, index) => (index === i ? { ...m, ...patch } : m)));
    setProbe((prev) => ({ ...prev, [models[i].id]: { pending: false, message: "" } }));
  }
  function changeProvider(i: number, provider: Provider) {
    const defaults: Partial<Record<Provider, Partial<ModelProfile>>> = {
      openai: { endpoint: "https://api.openai.com/v1", credential_env: "VIBEAUDIT_OPENAI_API_KEY", family: "gpt" },
      anthropic: {
        endpoint: "https://api.anthropic.com",
        credential_env: "VIBEAUDIT_ANTHROPIC_API_KEY",
        family: "claude",
      },
      nvidia_nim: { endpoint: "http://127.0.0.1:8001/v1", credential_env: "", family: "nemotron" },
      openai_compatible: { endpoint: "http://127.0.0.1:11434/v1", credential_env: "", family: "" },
      bedrock: {
        endpoint: "https://bedrock-runtime.us-east-1.amazonaws.com",
        credential_env: "",
        family: "claude",
        temperature: null,
      },
    };
    updateModel(i, { provider, model_id: "", aws_profile: "", ...defaults[provider] });
  }
  // The origins field is disabled under local_only; stale cloud entries must not narrow the loopback check.
  function modelOrigins() {
    return dataPolicy === "local_only" ? [] : split(origins);
  }
  async function probeModel(model: ModelProfile) {
    setProbe((prev) => ({
      ...prev,
      [model.id]: { pending: true, message: t("檢查端點與能力…", "Checking endpoint and capabilities…") },
    }));
    try {
      const result = await api<Record<string, unknown>>("/models/probe", {
        profile: model,
        data_policy: dataPolicy,
        allowed_model_origins: modelOrigins(),
        budget,
      });
      const ok = result.available === false || result.ok === false || result.status === "failed" ? false : true;
      setProbe((prev) => ({ ...prev, [model.id]: { pending: false, ok, message: stringify(result) } }));
    } catch (e) {
      setProbe((prev) => ({
        ...prev,
        [model.id]: { pending: false, ok: false, message: e instanceof Error ? e.message : String(e) },
      }));
    }
  }
  function parseCases(): TestCase[] {
    try {
      return JSON.parse(caseText) as TestCase[];
    } catch {
      throw new Error(
        t("自訂案例不是有效的 JSON 陣列，請先修正。", "The custom cases are not a valid JSON array; fix them first."),
      );
    }
  }
  function configuration(): RunInput {
    return {
      ...extensions,
      schema_version: 2,
      name: name.trim(),
      mode,
      source_path: mode === "demo" ? "" : source.trim(),
      deployment_id: mode === "demo" ? "" : deployment.trim(),
      target_url: mode === "demo" ? "" : target.trim(),
      data_policy: mode === "demo" ? "local_only" : dataPolicy,
      allowed_model_origins: mode === "demo" ? [] : modelOrigins(),
      allowed_target_ips: mode === "demo" ? [] : split(ips),
      allowed_requests:
        mode === "demo"
          ? []
          : requests
              .split("\n")
              .filter((s) => s.trim())
              .map((s) => {
                const r = parseRequestLine(s);
                if (!r)
                  throw new Error(
                    t(
                      `允許的請求格式不正確，請先修正：${s.trim()}`,
                      `An allowed request line is invalid; fix it first: ${s.trim()}`,
                    ),
                  );
                return r;
              }),
      budget,
      models,
      auth_profiles: mode === "demo" ? [] : authProfiles,
      notes,
      parent_run_id: null,
      cases: mode === "live" && caseText.trim() ? parseCases() : [],
      unredacted_literals:
        mode === "live"
          ? literals
              .split("\n")
              .map((s) => s.trim())
              .filter(Boolean)
          : [],
      ...(mode === "live" && targetCaPem.trim() ? { target_ca_pem: targetCaPem.trim() } : {}),
    };
  }
  function loadConfiguration(input: RunInput) {
    setName(input.name);
    setMode(input.mode);
    setSource(input.source_path);
    setTarget(input.target_url);
    setDeployment(input.deployment_id);
    setDataPolicy(input.data_policy);
    setOrigins(input.allowed_model_origins.join("\n"));
    setIps(input.allowed_target_ips.join("\n"));
    setRequests(input.allowed_requests.map(requestLine).join("\n"));
    setBudget(input.budget);
    setModels(input.models.length ? input.models : demoModels());
    setAuthProfiles(input.auth_profiles);
    setNotes(input.notes);
    setCaseText(input.cases.length ? JSON.stringify(input.cases, null, 2) : "");
    setLiterals((input.unredacted_literals ?? []).join("\n"));
    setTargetCaPem(input.target_ca_pem ?? "");
    setExtensions({
      ...defaultExtensions(),
      requirements: input.requirements ?? [],
      runtime_profile: input.runtime_profile ?? "default",
      fixture_profile: input.fixture_profile ?? null,
      static_tools: input.static_tools ?? ["semgrep", "osv", "gitleaks"],
      deployment_header: input.deployment_header ?? null,
    });
    setProbe({});
    setFormError("");
  }
  async function submit(e: FormEvent) {
    e.preventDefault();
    setFormError("");
    if (validation.length) {
      setFormError(validation.join(" "));
      return;
    }
    try {
      await onCreate(configuration());
    } catch {
      /* Shared API notice retains the failure. */
    }
  }

  return (
    <>
      <div className="page-heading">
        <div>
          <div className="eyebrow">NEW ASSESSMENT</div>
          <h1>{t("建立一個有邊界的評估", "Create a bounded assessment")}</h1>
          <p>
            {t(
              "設定目標、審查模型與執行預算。系統會依序檢查階段條件。",
              "Set the target, review models and run budget. The system checks each stage's conditions in order.",
            )}
          </p>
        </div>
        <span className="local-label">
          <Icon name="lock" size={16} />
          {t("本地執行", "Runs locally")}
        </span>
      </div>
      <form onSubmit={submit} className="create-form">
        <div className="create-main">
          <ProjectControls configuration={configuration} onLoad={loadConfiguration} />
          <Panel title={t("評估方式", "Assessment type")} eyebrow="01 / WORKSPACE">
            <div className="mode-switch">
              {(["demo", "live"] as const).map((value) => (
                <button
                  type="button"
                  key={value}
                  className={mode === value ? "mode-option selected" : "mode-option"}
                  onClick={() => changeMode(value)}
                >
                  <span className="mode-option-top">
                    <Icon name={value === "demo" ? "chip" : "shield"} />
                    <span className="radio-dot" />
                  </span>
                  <strong>
                    {value === "demo" ? t("合成示範", "Synthetic demo") : t("實際評估", "Live assessment")}
                  </strong>
                  <p>
                    {value === "demo"
                      ? t(
                          "不用金鑰。在本地 fixture 上走完驗證流程。",
                          "No keys needed. Runs the verification flow on a local fixture.",
                        )
                      : t(
                          "使用真實模型審查程式，測試你提供的 staging。",
                          "Reviews code with real models and tests the staging you provide.",
                        )}
                  </p>
                </button>
              ))}
            </div>
            <Field label={t("評估名稱", "Assessment name")}>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                maxLength={140}
                placeholder={t("例如：客服 Agent 上線前評估", "For example: pre-launch review of the support agent")}
                required
              />
            </Field>
            {mode === "demo" && (
              <div className="notice subtle compact">
                <Icon name="file" size={17} />
                <p>
                  {t(
                    "示範會真正建立並啟動後端流程，但所有模型輸出與情境都是合成資料。",
                    "The demo really creates and starts the backend flow, but every model output and scenario is synthetic.",
                  )}
                </p>
              </div>
            )}
          </Panel>
          <Panel title={t("來源與測試範圍", "Source and test scope")} eyebrow="02 / AUTHORIZED SCOPE">
            <fieldset disabled={mode === "demo"} className={mode === "demo" ? "disabled-scope" : ""}>
              <Field
                label={t("本機程式來源", "Local source code")}
                hint={t(
                  "只讀取程式，不在主機上執行來源專案。",
                  "Code is only read; the source project never runs on this host.",
                )}
              >
                <input
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                  placeholder={t("C:\\projects\\my-app 或 /home/me/my-app", "C:\\projects\\my-app or /home/me/my-app")}
                />
              </Field>
              <div className="form-grid">
                <Field label={t("隔離 staging URL", "Isolated staging URL")}>
                  <input
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    placeholder="http://127.0.0.1:8080"
                  />
                </Field>
                <Field
                  label={t("部署識別", "Deployment ID")}
                  hint={t("例如 commit SHA 或部署版本。", "For example a commit SHA or deployment version.")}
                >
                  <input
                    value={deployment}
                    onChange={(e) => setDeployment(e.target.value)}
                    placeholder="staging-2026-09-24"
                  />
                </Field>
              </div>
              <Field
                label={t("允許的目標 IP", "Allowed target IPs")}
                hint={t(
                  "逗號或換行分隔；重新導向不會自動放行。",
                  "Separate with commas or new lines; redirects are never allowed automatically.",
                )}
              >
                <textarea value={ips} onChange={(e) => setIps(e.target.value)} rows={2} placeholder="127.0.0.1" />
              </Field>
              <Field
                label={t("精確允許的請求", "Exactly allowed requests")}
                hint={t(
                  "每行一組方法＋路徑。留白會阻擋全部黑箱請求；不代表允許全站。POST 只用於可重置的隔離環境。模型設計的案例只能把本文送到標 model-body 的端點；它可用的 header 值也只限行末 JSON 列出的值，沒列就不能帶 header。",
                  "One method + path per line. Leaving it blank blocks every black-box request; it never means the whole site is allowed. Use POST only on an isolated environment that can be reset. A model-designed case sends a body only to endpoints marked model-body, and uses only the header values listed in that line's trailing JSON; with no list it sends no header.",
                )}
              >
                <textarea
                  value={requests}
                  onChange={(e) => setRequests(e.target.value)}
                  rows={3}
                  placeholder={'GET /api/profile {"Accept":["application/json"]}\nPOST /chat model-body'}
                  spellCheck={false}
                />
              </Field>
              <Field
                label={t("目標自訂 CA 憑證 PEM（可選）", "Custom target CA PEM (optional)")}
                hint={t(
                  "若 HTTPS staging 目標使用自簽或內網 CA，貼上 PEM 內容以供 supervisor 驗證 TLS。",
                  "If the HTTPS staging target uses a private or self-signed CA, paste its PEM here for supervisor TLS verification.",
                )}
              >
                <textarea
                  value={targetCaPem}
                  onChange={(e) => setTargetCaPem(e.target.value)}
                  rows={2}
                  placeholder="-----BEGIN CERTIFICATE-----"
                  spellCheck={false}
                />
              </Field>
            </fieldset>
            {mode === "demo" && (
              <p className="field-hint">
                {t("示範模式不需要目標、路徑或部署設定。", "Demo mode needs no target, paths or deployment settings.")}
              </p>
            )}
          </Panel>
          <Panel title={t("指揮官與審查員", "Commander and reviewers")} eyebrow="03 / INDEPENDENT REVIEW">
            <div className="model-intro">
              <p>
                {t(
                  "三位審查員各自處理相同核心問題，封存初審後再整合證據。不同模型不保證消除共同偏誤。",
                  "Each of the three reviewers handles the same core questions; initial reviews are sealed before the evidence is combined. Different models do not guarantee that shared bias is removed.",
                )}
              </p>
              {mode === "demo" && <Badge value="demo">{t("全部為合成模型", "All synthetic models")}</Badge>}
            </div>
            {mode === "live" && (
              <div className="policy-fields">
                <Field label={t("程式資料政策", "Code data policy")}>
                  <select
                    value={dataPolicy}
                    onChange={(e) => {
                      const value = e.target.value as "local_only" | "cloud_allowed";
                      setDataPolicy(value);
                      setProbe({});
                      if (value === "local_only")
                        setModels((prev) =>
                          prev.map((m) =>
                            m.provider === "openai" || m.provider === "anthropic" || m.provider === "bedrock"
                              ? {
                                  ...m,
                                  provider: "openai_compatible",
                                  model_id: "",
                                  family: "",
                                  endpoint: "http://127.0.0.1:11434/v1",
                                  credential_env: "",
                                }
                              : m,
                          ),
                        );
                    }}
                  >
                    <option value="local_only">{t("僅本地模型", "Local models only")}</option>
                    <option value="cloud_allowed">{t("允許指定雲端模型", "Named cloud models allowed")}</option>
                  </select>
                </Field>
                <Field
                  label={t("允許的模型 origins", "Allowed model origins")}
                  hint={t(
                    "包含通訊協定、主機與埠；不包含 /v1 等路徑。",
                    "Include scheme, host and port; no path such as /v1.",
                  )}
                >
                  <textarea
                    disabled={dataPolicy === "local_only"}
                    value={origins}
                    onChange={(e) => setOrigins(e.target.value)}
                    rows={2}
                    placeholder={
                      dataPolicy === "local_only"
                        ? t("本地政策由後端驗證端點", "Under the local policy the backend validates endpoints")
                        : "https://api.openai.com\nhttps://api.anthropic.com"
                    }
                  />
                </Field>
              </div>
            )}
            <div className="model-configs">
              {models.map((model, i) => (
                <details className="model-config" key={model.id} open={mode === "live"}>
                  <summary>
                    <span className={`agent-avatar a${i}`}>
                      <Icon name={i === 0 ? "shield" : "chip"} size={18} />
                    </span>
                    <div>
                      <strong>{ROLE_LABELS[model.role]}</strong>
                      <small>
                        {PROVIDERS[model.provider]} · {model.model_id || t("尚未設定模型", "No model configured yet")}
                      </small>
                    </div>
                    <code>{model.id}</code>
                    <Icon name="chevron" size={15} />
                  </summary>
                  <fieldset disabled={mode === "demo"}>
                    <div className="form-grid">
                      <Field label={t("模型供應商", "Model provider")}>
                        <select value={model.provider} onChange={(e) => changeProvider(i, e.target.value as Provider)}>
                          {mode === "demo" ? (
                            <option value="demo">{t("本地合成示範", "Local synthetic demo")}</option>
                          ) : (
                            Object.entries(PROVIDERS)
                              .filter(([p]) => p !== "demo")
                              .map(([p, label]) => (
                                <option
                                  key={p}
                                  value={p}
                                  disabled={
                                    dataPolicy === "local_only" && ["openai", "anthropic", "bedrock"].includes(p)
                                  }
                                >
                                  {label}
                                </option>
                              ))
                          )}
                        </select>
                      </Field>
                      <Field label={t("模型 ID", "Model ID")}>
                        <input
                          value={model.model_id}
                          onChange={(e) => updateModel(i, { model_id: e.target.value })}
                          placeholder={t("填入端點提供的精確模型 ID", "Enter the exact model ID the endpoint serves")}
                        />
                      </Field>
                      <Field label={t("模型家族", "Model family")}>
                        <input
                          value={model.family}
                          onChange={(e) => updateModel(i, { family: e.target.value })}
                          placeholder={t("例如 claude / gpt / nemotron", "For example claude / gpt / nemotron")}
                        />
                      </Field>
                      <Field label={t("API 端點", "API endpoint")}>
                        <input
                          value={model.endpoint}
                          onChange={(e) => updateModel(i, { endpoint: e.target.value })}
                          placeholder="http://127.0.0.1:11434/v1"
                        />
                      </Field>
                      {model.provider === "bedrock" ? (
                        <Field
                          label={t("AWS profile 名稱", "AWS profile name")}
                          hint={t(
                            "以這個 profile 的登入（例如 aws sso login）簽章；後端只接受 VIBEAUDIT_BEDROCK_PROFILES 列出的 profile。",
                            "Requests are signed with this profile's login (for example aws sso login); the backend accepts only profiles listed in VIBEAUDIT_BEDROCK_PROFILES.",
                          )}
                        >
                          <input
                            value={model.aws_profile ?? ""}
                            onChange={(e) => updateModel(i, { aws_profile: e.target.value })}
                            autoComplete="off"
                            spellCheck={false}
                            placeholder="my-sso-profile"
                          />
                        </Field>
                      ) : (
                        <Field
                          label={t("金鑰的環境變數名稱", "Key environment variable name")}
                          hint={t(
                            "只填名稱；請勿貼上實際金鑰。金鑰只會送到操作者在 VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS 綁定的 origin。",
                            "Name only; never paste the actual key. The key is sent only to the origin the operator binds in VIBEAUDIT_MODEL_CREDENTIAL_ORIGINS.",
                          )}
                        >
                          <input
                            value={model.credential_env}
                            onChange={(e) => updateModel(i, { credential_env: e.target.value })}
                            autoComplete="off"
                            spellCheck={false}
                            placeholder={t(
                              "例如 VIBEAUDIT_OPENAI_API_KEY；本地可空白",
                              "For example VIBEAUDIT_OPENAI_API_KEY; may be blank for local",
                            )}
                          />
                        </Field>
                      )}
                      {model.role === "fallback" && (
                        <div className="field">
                          <span>{t("代替的 Agent", "Stands in for")}</span>
                          <div className="check-options" role="group" aria-label={t("代替的 Agent", "Stands in for")}>
                            {models
                              .filter((m) => m.role !== "fallback")
                              .map((m) => (
                                <label key={m.id}>
                                  <input
                                    type="checkbox"
                                    checked={model.fallback_for?.includes(m.id) ?? false}
                                    onChange={(e) =>
                                      updateModel(i, {
                                        fallback_for: e.target.checked
                                          ? [...(model.fallback_for ?? []), m.id]
                                          : (model.fallback_for ?? []).filter((id) => id !== m.id),
                                      })
                                    }
                                  />{" "}
                                  <code>{m.id}</code> {ROLE_LABELS[m.role]}
                                </label>
                              ))}
                          </div>
                          <small>
                            {t(
                              "只在這些 Agent 拒答或輸出被截斷時代答，並記在報告的能力限制；其他失敗照常停止。審查員的備援須是其他審查員沒用的模型家族。",
                              "Answers only when one of these agents refuses or is truncated, and the report records it under capability limits; any other failure still stops the run. A reviewer's fallback must be a family no other reviewer uses.",
                            )}
                          </small>
                        </div>
                      )}
                      <Field label={t("單次輸出 token 上限", "Output token limit per call")}>
                        <input
                          type="number"
                          min={256}
                          max={32768}
                          value={model.max_output_tokens}
                          onChange={(e) => updateModel(i, { max_output_tokens: Number(e.target.value) })}
                        />
                      </Field>
                      {model.provider !== "bedrock" && (
                        <Field
                          label={t("JSON 輸出方式", "JSON output mode")}
                          hint={t(
                            "LM Studio 等只接受 schema 的伺服器請選 json_schema；回覆一樣會在本機依 schema 驗證。",
                            "Pick json_schema for servers such as LM Studio that accept only a schema; answers are still validated locally against it.",
                          )}
                        >
                          <select
                            value={model.json_mode ?? "json_object"}
                            onChange={(e) =>
                              updateModel(i, { json_mode: e.target.value as "json_object" | "json_schema" })
                            }
                          >
                            <option value="json_object">json_object</option>
                            <option value="json_schema">json_schema</option>
                          </select>
                        </Field>
                      )}
                      <Field
                        label="Temperature"
                        hint={t(
                          "留空使用模型預設值；部分推理模型只接受預設值。",
                          "Leave blank for the model default; some reasoning models accept only the default.",
                        )}
                      >
                        <input
                          type="number"
                          min={0}
                          max={2}
                          step={0.1}
                          value={model.temperature ?? ""}
                          onChange={(e) =>
                            updateModel(i, { temperature: e.target.value === "" ? null : Number(e.target.value) })
                          }
                          placeholder={t("模型預設", "Model default")}
                        />
                      </Field>
                    </div>
                    {mode === "live" && (
                      <button
                        className="button secondary small"
                        type="button"
                        disabled={!connected || probe[model.id]?.pending || !model.model_id || !model.endpoint}
                        onClick={() => void probeModel(model)}
                      >
                        <Icon name="pulse" size={14} />
                        {probe[model.id]?.pending
                          ? t("檢查中…", "Checking…")
                          : t("檢查模型連線與能力", "Check model connection and capabilities")}
                      </button>
                    )}
                  </fieldset>
                  {mode === "live" && (
                    <ModelPresetControls model={model} onLoad={(profile) => updateModel(i, profile)} />
                  )}{" "}
                  {model.role !== "commander" && model.role !== "reviewer" && (
                    <button
                      type="button"
                      className="button secondary small"
                      onClick={() =>
                        setModels(
                          models
                            .filter((m) => m.id !== model.id)
                            .map((m) =>
                              m.fallback_for
                                ? { ...m, fallback_for: m.fallback_for.filter((id) => id !== model.id) }
                                : m,
                            ),
                        )
                      }
                    >
                      {t("移除此專責 Agent", "Remove this dedicated agent")}
                    </button>
                  )}
                  {probe[model.id]?.message && (
                    <div className={`probe-result ${probe[model.id].ok === false ? "error" : ""}`} role="status">
                      <SafeText value={probe[model.id].message} />
                    </div>
                  )}
                </details>
              ))}
            </div>
            {mode === "live" && (
              <div className="workspace-actions">
                <label className="field">
                  <span>{t("選配專責 Agent", "Optional dedicated agents")}</span>
                  <select value={specialRole} onChange={(e) => setSpecialRole(e.target.value as ModelProfile["role"])}>
                    {Object.entries(ROLE_LABELS)
                      .filter(([role]) => !["commander", "reviewer"].includes(role))
                      .map(([role, label]) => (
                        <option key={role} value={role}>
                          {label}
                        </option>
                      ))}
                  </select>
                </label>
                <button
                  type="button"
                  className="button secondary small"
                  disabled={models.some((m) => m.role === specialRole)}
                  onClick={() =>
                    setModels([
                      ...models,
                      {
                        id: specialRole,
                        role: specialRole,
                        provider: "openai_compatible",
                        model_id: "",
                        family: "",
                        endpoint: "",
                        credential_env: "",
                        temperature: 0,
                        max_output_tokens: 3000,
                        ...(specialRole === "fallback" ? { fallback_for: [] } : {}),
                      },
                    ])
                  }
                >
                  {t("新增專責 Agent", "Add dedicated agent")}
                </button>
              </div>
            )}
            {mode === "live" && (
              <p className="field-hint">
                {t(
                  "檢查模型可能產生供應商用量。模型探測結果不代表資安偵測品質；後端仍會執行正式預檢。",
                  "Checking a model may incur provider usage. A probe result says nothing about security detection quality; the backend still runs its own preflight.",
                )}
              </p>
            )}
          </Panel>
          <ExecutionSettings value={extensions} onChange={setExtensions} disabled={mode === "demo"} />
          <Panel title={t("補充需求", "Additional requirements")} eyebrow="04 / CONTEXT">
            {mode === "live" && <AuthProfilesEditor profiles={authProfiles} onChange={setAuthProfiles} />}
            <Field
              label={t("評估備註", "Assessment notes")}
              hint={t(
                "業務安全條件、優先關注的功能，或目前已知限制。",
                "Business security conditions, features to focus on, or known limits.",
              )}
            >
              <textarea
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                rows={3}
                placeholder={t(
                  "例如：不同租戶不能存取彼此的客服紀錄。",
                  "For example: tenants must not access each other's support records.",
                )}
              />
            </Field>
            {mode === "live" && (
              <details className="text-details">
                <summary>
                  {t("進階：提供具明確 oracle 的測試案例", "Advanced: provide test cases with explicit oracles")}
                </summary>
                <p className="field-hint">
                  {t(
                    "可貼上契約中的 Case JSON 陣列。後端會檢查威脅關聯、必要觀測、來源摘要與執行範圍；不完整案例不會自動通過。",
                    "Paste a JSON array of Cases from the contract. The backend checks threat links, required observations, source digest and execution scope; incomplete cases never pass automatically.",
                  )}
                </p>
                <label className="sr-only" htmlFor="case-json">
                  {t("自訂案例 JSON", "Custom case JSON")}
                </label>
                <textarea
                  id="case-json"
                  className="code-input"
                  rows={8}
                  value={caseText}
                  onChange={(e) => setCaseText(e.target.value)}
                  placeholder="[]"
                  spellCheck={false}
                />
              </details>
            )}
            {mode === "live" && (
              <details className="text-details">
                <summary>
                  {t("進階：不遮蔽的測試用假憑證", "Advanced: synthetic test credentials left unredacted")}
                </summary>
                <p className="field-hint">
                  {t(
                    "原始碼快照會遮蔽疑似機密的值，審查員因此看不到靶場的種子 session 等假憑證。這裡每行列一個確切的值，完全相同的值才不遮蔽，並會原樣送給模型；報告會記下有幾個未遮蔽。只列合成的測試值，不能是模型金鑰。",
                    "The source snapshot redacts values that look secret, so reviewers cannot see synthetic credentials such as a fixture's seeded sessions. List one exact value per line: only an identical value stays unredacted, and it is sent to the models as written; the report records how many were left unredacted. List synthetic test values only, never a model key.",
                  )}
                </p>
                <label className="sr-only" htmlFor="unredacted-literals">
                  {t("不遮蔽的測試字面值", "Unredacted test literals")}
                </label>
                <textarea
                  id="unredacted-literals"
                  className="code-input"
                  rows={3}
                  value={literals}
                  onChange={(e) => setLiterals(e.target.value)}
                  placeholder="fixture-web-a"
                  spellCheck={false}
                  autoComplete="off"
                />
              </details>
            )}
          </Panel>
        </div>
        <aside className="create-summary">
          <Panel title={t("執行預算", "Run budget")} eyebrow="BOUND THE RUN">
            <div className="budget-fields">
              {(
                [
                  ["max_seconds", t("時間上限", "Time limit"), t("秒", "s")],
                  ["max_requests", t("目標請求上限", "Target request limit"), t("次", "requests")],
                  ["max_model_calls", t("模型呼叫上限", "Model call limit"), t("次", "calls")],
                  ["max_tokens", t("模型 token 上限", "Model token limit"), "tokens"],
                ] as const
              ).map(([key, label, unit]) => (
                <Field label={label} key={key}>
                  <div className="input-unit">
                    <input
                      type="number"
                      min={1}
                      step={1}
                      value={budget[key]}
                      onChange={(e) => setBudget({ ...budget, [key]: Number(e.target.value) })}
                    />
                    <span>{unit}</span>
                  </div>
                </Field>
              ))}
            </div>
            <div className="summary-divider" />
            <div className="run-summary-row">
              <span>{t("模式", "Mode")}</span>
              <strong>
                {mode === "demo"
                  ? t("本地合成示範", "Local synthetic demo")
                  : t("實際資安評估", "Live security assessment")}
              </strong>
            </div>
            <div className="run-summary-row">
              <span>{t("審查小組", "Review panel")}</span>
              <strong>
                {t("1 指揮官 + 3 審查員", "1 commander + 3 reviewers")}
                {models.length > 4
                  ? t(` + ${models.length - 4} 位專責 Agent`, ` + ${models.length - 4} specialist agents`)
                  : ""}
              </strong>
            </div>
            <div className="run-summary-row">
              <span>{t("測試順序", "Test order")}</span>
              <strong>{t("白箱 → 建模 → 黑箱", "White-box → modeling → black-box")}</strong>
            </div>
            <div className="summary-divider" />
            <div className="summary-safety">
              <Icon name="lock" size={18} />
              <p>
                {mode === "demo"
                  ? t(
                      "示範只使用本地合成情境，不會呼叫設定中的外部服務。",
                      "The demo uses only local synthetic scenarios and never calls the external services in the settings.",
                    )
                  : t(
                      "限你擁有或已獲授權的隔離 staging。範圍、威脅與案例都通過閘門後，才發送測試請求。",
                      "Only for isolated staging you own or are authorized to test. Test requests go out only after scope, threats and cases pass their gates.",
                    )}
              </p>
            </div>
            {formError && (
              <div className="inline-warning" role="alert">
                {formError}
              </div>
            )}
            <button type="submit" className="button primary create-submit" disabled={busy || !connected}>
              {busy ? (
                <>
                  <span className="spinner" />
                  {t("正在建立…", "Creating…")}
                </>
              ) : (
                <>
                  {t("建立並開始", "Create and start")}
                  <Icon name="arrow" size={17} />
                </>
              )}
            </button>
            <p className="submit-note">
              {t(
                "超出預算或證據不足時，會保留缺口並停止相應操作。",
                "When the budget runs out or evidence is insufficient, the gap is kept and the related action stops.",
              )}
            </p>
          </Panel>
        </aside>
      </form>
    </>
  );
}
