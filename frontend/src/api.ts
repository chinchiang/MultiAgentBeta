import { t } from "./i18n";
// Cookies reach every port on this host, so the session cookie alone opens nothing. Every request also
// carries the CSRF token, kept in this page's port-scoped sessionStorage so a reload needs no startup token.
const CSRF_KEY = "vibeaudit.csrf";
let csrfToken = readStoredCSRF();
let startupToken = "";
function readStoredCSRF() {
  try {
    return typeof sessionStorage === "undefined" ? "" : (sessionStorage.getItem(CSRF_KEY) ?? "");
  } catch {
    return "";
  }
}
export function setCSRF(value: string) {
  csrfToken = value;
  // Once a session is established and holds a CSRF token, drop the launch token from memory.
  if (value) forgetStartupToken();
  try {
    if (typeof sessionStorage === "undefined") return;
    if (value) sessionStorage.setItem(CSRF_KEY, value);
    else sessionStorage.removeItem(CSRF_KEY);
  } catch {
    /* Storage unavailable: the token stays in memory for this page only. */
  }
}
// The launch URL carries the startup token in its fragment, which browsers never send to the server.
// Keep it in memory only, and drop it from the address bar and history as soon as the module loads.
function takeStartupToken() {
  if (typeof location === "undefined" || typeof history === "undefined") return startupToken;
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  if (token) {
    startupToken = token;
    history.replaceState(null, "", location.pathname + location.search);
  }
  return startupToken;
}
takeStartupToken();
// After logout the page must not quietly open a new session with the token it still holds.
export function forgetStartupToken() {
  startupToken = "";
}
/** The session ended on the service's side: idle too long, past its lifetime, evicted, or signed out. */
export class SessionEnded extends Error {
  override get message() {
    return t(
      "本機 session 已結束（閒置逾時、超過使用期限或已登出）。請用服務啟動時印出的網址重新開啟。",
      "The local session has ended (idle too long, past its lifetime, or signed out). Reopen the console with the URL printed when the service started.",
    );
  }
}
let sessionEndedListener: () => void = () => {};
/** The shell's hook for an ended session; returns the function that removes it. */
export function onSessionEnded(listener: () => void): () => void {
  sessionEndedListener = listener;
  return () => {
    if (sessionEndedListener === listener) sessionEndedListener = () => {};
  };
}
// The page now holds a dead CSRF token, and a startup token the service may have replaced: drop both, as a
// logout does, so the console asks for the startup URL instead of failing every request.
export function endSession(): SessionEnded {
  setCSRF("");
  forgetStartupToken();
  sessionEndedListener();
  return new SessionEnded();
}
function headers(path: string, json: boolean): Record<string, string> {
  const result: Record<string, string> = json ? { "Content-Type": "application/json" } : {};
  const token = path === "/session" ? takeStartupToken() : "";
  if (token) result["X-VibeAudit-Token"] = token;
  else if (csrfToken) result["X-CSRF-Token"] = csrfToken;
  return result;
}
/** A service error that reads in the console's current language: `detail_zh` is the Chinese wording of `detail`, when the service has one. */
class ServiceError extends Error {
  constructor(
    private readonly zh: string,
    private readonly en: string,
  ) {
    super();
  }
  override get message() {
    return t(this.zh, this.en);
  }
}
async function failure(response: Response): Promise<Error> {
  let data: unknown;
  try {
    data = await response.json();
  } catch {
    return new Error(
      t(
        `無法讀取服務回應（HTTP ${response.status}）。請確認本地 API 已啟動。`,
        `Cannot read the service response (HTTP ${response.status}). Make sure the local API is running.`,
      ),
    );
  }
  const { detail, detail_zh } = (data ?? {}) as { detail?: unknown; detail_zh?: unknown };
  // FastAPI reports a rejected body as a list of {loc, msg}; show each field and reason, not raw JSON.
  const en =
    typeof detail === "string"
      ? detail
      : Array.isArray(detail)
        ? detail
            .map((item) => {
              const { loc, msg } = (item ?? {}) as { loc?: unknown[]; msg?: unknown };
              const field = Array.isArray(loc) ? loc.filter((part) => part !== "body").join(".") : "";
              return `${field ? field + ": " : ""}${typeof msg === "string" ? msg : JSON.stringify(item)}`;
            })
            .join("; ")
        : JSON.stringify(detail ?? data);
  return new ServiceError(typeof detail_zh === "string" ? detail_zh : en, en);
}
export async function api<T>(
  path: string,
  body?: unknown,
  method: "GET" | "POST" | "PUT" = body === undefined ? "GET" : "POST",
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch(`/api${path}`, {
    method,
    signal,
    credentials: "same-origin",
    headers: headers(path, body !== undefined),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  signal?.throwIfAborted();
  if (path === "/session" && response.status === 401) {
    setCSRF("");
    throw new Error(
      t(
        "需要啟動權杖：請開啟本地服務啟動時印出的完整網址（含 #token=…）。",
        "A startup token is needed: open the full URL (with #token=…) that the local service printed when it started.",
      ),
    );
  }
  // Every other route answers 401 only when the session is gone (a wrong CSRF token is a 403).
  if (response.status === 401) throw endSession();
  if (!response.ok) {
    const error = await failure(response);
    signal?.throwIfAborted();
    throw error;
  }
  try {
    const value = (await response.json()) as T;
    signal?.throwIfAborted();
    return value;
  } catch {
    signal?.throwIfAborted();
    throw new Error(
      t(
        `無法讀取服務回應（HTTP ${response.status}）。請確認本地 API 已啟動。`,
        `Cannot read the service response (HTTP ${response.status}). Make sure the local API is running.`,
      ),
    );
  }
}
// A plain link cannot send the CSRF header, so exports are fetched and handed to the browser as a file.
export async function download(path: string, filename: string): Promise<void> {
  const response = await fetch(`/api${path}`, { credentials: "same-origin", headers: headers(path, false) });
  if (response.status === 401) throw endSession();
  if (!response.ok) throw await failure(response);
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
// EventSource cannot send headers either; read the event stream with fetch and report each event name.
export async function streamEvents(path: string, onEvent: (name: string) => void, signal: AbortSignal): Promise<void> {
  const response = await fetch(`/api${path}`, {
    credentials: "same-origin",
    headers: { ...headers(path, false), Accept: "text/event-stream" },
    signal,
  });
  signal.throwIfAborted();
  if (response.status === 401) throw endSession();
  if (!response.ok || !response.body) throw await failure(response);
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  // Only event names are used. Stop a malformed stream and let polling continue.
  const limit = 65536;
  let buffer = "";
  const nextBoundary = (text: string) => {
    const lf = text.indexOf("\n\n");
    const crlf = text.indexOf("\r\n\r\n");
    if (lf < 0) return crlf < 0 ? null : { index: crlf, size: 4 };
    if (crlf < 0 || lf < crlf) return { index: lf, size: 2 };
    return { index: crlf, size: 4 };
  };
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done || signal.aborted) return;
      buffer += value;
      for (let cut = nextBoundary(buffer); cut; cut = nextBoundary(buffer)) {
        if (cut.index > limit) return;
        const name = buffer
          .slice(0, cut.index)
          .split(/\r?\n/)
          .find((line) => line.startsWith("event:"))
          ?.slice(6)
          .trim();
        buffer = buffer.slice(cut.index + cut.size);
        if (signal.aborted) return;
        if (name) onEvent(name);
      }
      if (buffer.length > limit) return;
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
