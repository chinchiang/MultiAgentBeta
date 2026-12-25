import { useState } from "react";
import { t } from "./i18n";
import baseline from "./governance-baseline.json";
import "./governance.css";

type Finding = {
  advisory: string;
  package: string;
  version: string;
  severity: string;
  owner: string;
  review_due: string;
  targets: Record<string, string>;
};
type Report = { schema: string; commit: string; items: Finding[] };
const states = ["in_triage", "not_affected", "resolved"];
const levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
const validText = (s: unknown) => typeof s === "string" && /^[a-zA-Z0-9._+:~-]{1,160}$/.test(s);

export function readGovernance(text: string): Report {
  const report = JSON.parse(text);
  if (
    report?.schema !== baseline.schema ||
    typeof report.commit !== "string" ||
    !/^[0-9a-f]{40}$/.test(report.commit) ||
    !Array.isArray(report.items) ||
    report.items.length > 1000
  )
    throw Error();
  const seen = new Set<string>();
  for (const item of report.items) {
    if (
      !item ||
      ![item.advisory, item.package, item.version].every(validText) ||
      !levels.includes(item.severity) ||
      !["platform", "scanner"].includes(item.owner) ||
      typeof item.review_due !== "string" ||
      !/^\d{4}-\d{2}-\d{2}$/.test(item.review_due) ||
      new Date(item.review_due).toISOString().slice(0, 10) !== item.review_due ||
      !item.targets ||
      typeof item.targets !== "object" ||
      Array.isArray(item.targets)
    )
      throw Error();
    const targets = Object.entries(item.targets);
    const key = [item.advisory, item.package, item.version].join("/");
    if (
      seen.has(key) ||
      !targets.length ||
      targets.length > 16 ||
      !targets.every(
        ([k, v]) =>
          /^(worker|tools|tools-node|schemathesis|semgrep|zap|osv|gitleaks)\/(amd64|arm64)$/.test(k) &&
          typeof v === "string" &&
          states.includes(v),
      )
    )
      throw Error();
    seen.add(key);
  }
  return report;
}
function state(item: Finding) {
  const hits = Object.values(item.targets);
  return states.find((s) => hits.includes(s)) ?? "not_affected";
}
const status = (s: string) =>
  s === "in_triage"
    ? t("待查", "In triage")
    : s === "resolved"
      ? t("已修補", "Resolved")
      : t("不受影響", "Not affected");
const severity = (s: string) =>
  s === "CRITICAL"
    ? t("嚴重", "Critical")
    : s === "HIGH"
      ? t("高", "High")
      : s === "MEDIUM"
        ? t("中", "Medium")
        : s === "LOW"
          ? t("低", "Low")
          : t("未知", "Unknown");

export function Governance() {
  const [local, setLocal] = useState<Report | null>(null);
  const [invalid, setInvalid] = useState(false);
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("");
  const [level, setLevel] = useState("");
  const report = local ?? (baseline as Report);
  const today = new Date().toISOString().slice(0, 10);
  const open = report.items.filter((r) => state(r) === "in_triage");
  const overdue = (r: Finding) => state(r) === "in_triage" && r.review_due <= today;
  const hits = report.items.flatMap((r) => Object.values(r.targets));
  const visible = report.items
    .filter(
      (r) =>
        (!filter || (filter === "late" ? overdue(r) : filter === state(r))) &&
        (!level || level === r.severity) &&
        [r.advisory, r.package, r.version, ...Object.keys(r.targets)]
          .join(" ")
          .toLowerCase()
          .includes(query.trim().toLowerCase()),
    )
    .sort(
      (a, b) =>
        states.indexOf(state(a)) - states.indexOf(state(b)) ||
        a.review_due.localeCompare(b.review_due) ||
        a.advisory.localeCompare(b.advisory),
    );
  const reset = () => {
    setQuery("");
    setLevel("");
    setFilter("");
    setInvalid(false);
  };
  async function load(file: File) {
    setBusy(true);
    try {
      if (file.size > 2_000_000) throw Error();
      setLocal(readGovernance(await file.text()));
      reset();
    } catch {
      setInvalid(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="govern">
      <div className="page-heading">
        <div>
          <div className="eyebrow">SBOM / VEX</div>
          <h1>{t("供應鏈風險", "Supply chain risks")}</h1>
          <p>
            {local
              ? t(
                  "本機匯入，未驗證簽章。檔案僅在瀏覽器內讀取。",
                  "Local import. Signatures are unverified. The file stays in this browser.",
                )
              : t(
                  "內建基準取自第 231 號 PR 的雙架構稽核。期限採用本版政策。",
                  "Built-in baseline from PR #231 across both architectures. Deadlines follow the current policy.",
                )}{" "}
            <code>{report.commit.slice(0, 12)}</code>
          </p>
        </div>
      </div>
      <div className="gov-load">
        <label>
          {t("載入映像稽核產物 governance.json", "Load governance.json from the image audit")}{" "}
          <input
            type="file"
            accept=".json"
            disabled={busy}
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (f) void load(f);
            }}
          />
        </label>
        {local && (
          <button
            className="button"
            disabled={busy}
            onClick={() => {
              setLocal(null);
              reset();
            }}
          >
            {t("回到內建基準", "Restore baseline")}
          </button>
        )}
      </div>
      {invalid && (
        <p role="alert">
          {t("檔案格式不符或超過 2 MB，保留原有資料。", "Invalid file or over 2 MB. Previous data retained.")}
        </p>
      )}
      <div className="gov-grid">
        <article>
          {t("待查套件風險", "Package findings in triage")}
          <strong>{open.length}</strong>
          <span>
            {t("逾期", "Overdue")} {open.filter(overdue).length}
          </span>
        </article>
        <article>
          {t("待查命中", "Hits in triage")}
          <strong>{hits.filter((x) => x === "in_triage").length}</strong>
          <span>
            {t("原始命中", "Raw hits")} {hits.length}
          </span>
        </article>
        <article>
          {t("有修補證據", "Resolved hits")}
          <strong>{hits.filter((x) => x === "resolved").length}</strong>
          <span>
            {t("不受影響", "Not affected")} {hits.filter((x) => x === "not_affected").length}
          </span>
        </article>
        <article>
          {t("風險組數總覽", "Package findings")}
          <strong>
            {open.length} / {report.items.length}
          </strong>
          <span>{t("待查 / 全部組數", "In triage / total")}</span>
        </article>
      </div>
      <p>
        {t(
          "每組依套件版本和公告彙整，任一映像待查就保留該組。展開可查看各架構判定。",
          "A package version and advisory stay in triage if any image needs review. Expand for individual targets.",
        )}
      </p>
      <div className="gov-filters">
        <input
          type="search"
          aria-label={t("搜尋風險", "Search findings")}
          placeholder={t("公告、套件或映像", "Advisory, package or image")}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <select aria-label={t("處置狀態", "Disposition")} value={filter} onChange={(e) => setFilter(e.target.value)}>
          <option value="">{t("全部狀態", "All states")}</option>
          {states.map((s) => (
            <option value={s} key={s}>
              {status(s)}
            </option>
          ))}
          <option value="late">{t("逾期", "Overdue")}</option>
        </select>
        <select aria-label={t("風險等級", "Severity")} value={level} onChange={(e) => setLevel(e.target.value)}>
          <option value="">{t("全部等級", "All severities")}</option>
          {levels.map((s) => (
            <option value={s} key={s}>
              {severity(s)}
            </option>
          ))}
        </select>
        <output>
          {visible.length} / {report.items.length}
        </output>
      </div>
      <div className="gov-table">
        <table>
          <thead>
            <tr>
              {[
                t("公告與套件", "Advisory and package"),
                t("等級", "Severity"),
                t("狀態", "State"),
                t("責任團隊", "Owner"),
                t("審查期限（UTC）", "Review by (UTC)"),
              ].map((h) => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visible.map((r) => (
              <tr key={[r.advisory, r.package, r.version].join("/")}>
                <td>
                  <details>
                    <summary>
                      {r.advisory} · {Object.keys(r.targets).length}
                      <br />
                      <code>
                        {r.package}@{r.version}
                      </code>
                    </summary>
                    {Object.entries(r.targets).map(([name, s]) => (
                      <div key={name}>
                        {name} · {status(s)}
                      </div>
                    ))}
                  </details>
                </td>
                <td>{severity(r.severity)}</td>
                <td>{status(state(r))}</td>
                <td>{r.owner === "platform" ? t("平台", "Platform") : t("掃描器", "Scanner")}</td>
                <td className={overdue(r) ? "late" : ""}>{state(r) === "in_triage" ? r.review_due : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!visible.length && <p>{t("沒有符合條件的項目。", "No matching items.")}</p>}
      </div>
    </section>
  );
}
