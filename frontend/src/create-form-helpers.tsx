import { t } from "./i18n";
import type { AuthProfile, Budget, ModelProfile, RunInput } from "./types";
import { Field, Icon } from "./ui";

export function AuthProfilesEditor({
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

export const demoModels = (): ModelProfile[] =>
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

export const defaultBudget: Budget = { max_seconds: 600, max_requests: 30, max_model_calls: 20, max_tokens: 50000 };

export type AllowedRequest = RunInput["allowed_requests"][number];

// One allowed request per line: METHOD /path, then optional model-body, then an optional JSON object of the header
// values a model-designed case may use on this endpoint, e.g. GET /api {"Accept":["application/json","text/html"]}.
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

export const splitTokens = (v: string) =>
  v
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

export function validateRunForm(state: {
  name: string;
  budget: Budget;
  mode: "demo" | "live";
  source: string;
  target: string;
  deployment: string;
  ips: string;
  requests: string;
  models: ModelProfile[];
  dataPolicy: "local_only" | "cloud_allowed";
  origins: string;
  authProfiles: AuthProfile[];
  literals: string;
  caseText: string;
}): string[] {
  const {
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
    authProfiles,
    literals,
    caseText,
  } = state;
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
  if (mode !== "live") return errors;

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
  if (!splitTokens(ips).length)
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
  if (dataPolicy === "cloud_allowed" && !splitTokens(origins).length)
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
    errors.push(t("三位審查員需要三個不同的模型家族。", "The three reviewers need three different model families."));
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
      t("單次模型輸出須介於 256 與 32,768 tokens。", "Output per model call must be between 256 and 32,768 tokens."),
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
  return errors;
}
