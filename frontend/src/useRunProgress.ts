import { useEffect } from "react";
import { api, endSession, SessionEnded, streamEvents } from "./api";
import { t } from "./i18n";
import type { Run } from "./types";

const interval = 2500;

export function useRunProgress(
  id: string | undefined,
  status: string | undefined,
  update: (run: Run) => void,
  report: (message: string) => void,
) {
  useEffect(() => {
    if (!id || !["created", "running", "cancelling"].includes(status ?? "")) return;
    const path = `/runs/${encodeURIComponent(id)}`;
    const stream = new AbortController();
    let active = true;
    let pending: AbortController | undefined;
    let dirty = false;
    let delay = interval;
    let timer: number;

    const stop = () => {
      active = false;
      window.clearTimeout(timer);
      stream.abort();
      pending?.abort();
    };
    const refresh = async () => {
      if (!active) return;
      if (pending) {
        dirty = true;
        return;
      }
      window.clearTimeout(timer);
      dirty = false;
      const read = new AbortController();
      pending = read;
      const timeout = window.setTimeout(() => read.abort(), 15000);
      try {
        const run = await api<Run>(path, undefined, "GET", read.signal);
        if (!active) return;
        read.signal.throwIfAborted();
        update(run);
        delay = interval;
      } catch (e) {
        if (!active) return;
        if (e instanceof SessionEnded) {
          stop();
          return;
        }
        if (delay === interval)
          report(
            t(
              `更新中斷：${e instanceof Error ? e.message : "連線失敗"}。重新連線後可查看已保存進度。`,
              `Updates stopped: ${e instanceof Error ? e.message : "connection failed"}. Reconnect to see the saved progress.`,
            ),
          );
        delay = Math.min(delay * 2, 30000);
      } finally {
        window.clearTimeout(timeout);
        pending = undefined;
        if (active) {
          if (dirty && delay === interval) void refresh();
          else timer = window.setTimeout(refresh, delay);
        }
      }
    };
    timer = window.setTimeout(refresh, delay);
    // Keep polling if the stream closes. A terminal event can arrive during a stale read.
    streamEvents(
      path + "/events",
      (name) => {
        if (!active || stream.signal.aborted) return;
        if (name === "expired") {
          stop();
          endSession();
          return;
        }
        if (name === "done") stream.abort();
        if (delay === interval || name === "done") void refresh();
      },
      stream.signal,
    ).catch(() => {});
    return stop;
  }, [id, status, update, report]);
}
