import { t } from "./i18n";
import type { Capabilities, Session } from "./types";
import { Badge, Empty, Icon, Panel, SafeText } from "./ui";

// Tools and runtime, as the local backend reports them.
// The backend sends each limitation in English and, in the same order, in Chinese; fall back to English if they differ.
export const limitationText = (source: { limitations: string[]; limitations_zh?: string[] } | null) => {
  const en = source?.limitations ?? [];
  const zh = source?.limitations_zh;
  return zh && zh.length === en.length ? en.map((text, i) => t(zh[i], text)) : en;
};
export function CapabilitiesView({
  capabilities,
  session,
}: {
  capabilities: Capabilities | null;
  session: Session | null;
}) {
  return (
    <>
      <div className="page-heading">
        <div>
          <div className="eyebrow">HONEST CAPABILITIES</div>
          <h1>{t("工具與執行環境", "Tools and runtime")}</h1>
          <p>
            {t(
              "能力可用、受限或尚未實作，都由本地後端如實回報。",
              "The local backend reports truthfully whether each capability is available, limited or not yet implemented.",
            )}
          </p>
        </div>
        <span className="local-label">
          <Icon name="chip" size={17} />
          {t("即時能力清單", "Live capability list")}
        </span>
      </div>
      <div className="capabilities-grid">
        {capabilities?.tools.map((tool) => (
          <article className="capability-card" key={tool.id}>
            <div>
              <span className="tool-icon">
                <Icon name="chip" />
              </span>
              <Badge value={tool.available ? "completed" : "blocked"}>
                {tool.available ? t("可使用", "Available") : t("尚不可使用", "Not available yet")}
              </Badge>
            </div>
            <h3>{tool.id}</h3>
            <p>{t(tool.detail, tool.detail_en ?? tool.detail)}</p>
            <code>{tool.status}</code>
          </article>
        ))}
      </div>
      {!capabilities?.tools?.length && (
        <Empty title={t("尚無工具清單", "No tool list yet")}>
          {t("確認本地服務連線，然後更新執行環境。", "Check the local service connection, then refresh the runtime.")}
        </Empty>
      )}
      <div className="detail-columns">
        <Panel title={t("已知限制", "Known limitations")} eyebrow="LIMITATIONS">
          <ul className="limitations">
            {[...limitationText(session), ...limitationText(capabilities)]
              .filter((v, i, a) => a.indexOf(v) === i)
              .map((text, i) => (
                <li key={i}>
                  <Icon name="alert" size={16} />
                  <span>{text}</span>
                </li>
              ))}
          </ul>
        </Panel>
        <Panel title={t("執行環境資訊", "Runtime information")} eyebrow="RUNTIME">
          <SafeText value={capabilities?.runtime ?? {}} />
        </Panel>
      </div>
    </>
  );
}
