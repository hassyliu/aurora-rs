import { useEffect } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { getToken } from "./api";
import type { Server, ServerEvent } from "./types";

function patchLive(qc: QueryClient, e: Extract<ServerEvent, { type: "metric" }>) {
  const apply = (s: Server): Server => (s.id === e.server_id && e.data ? { ...s, live: e.data } : s);
  qc.setQueryData<Server[]>(["servers"], (l) => l?.map(apply));
  qc.setQueryData<Server>(["server", e.server_id], (s) => (s ? apply(s) : s));
}

/** 订阅后端 SSE，按事件精确刷新缓存 */
export function useLiveEvents(enabled: boolean) {
  const qc = useQueryClient();
  useEffect(() => {
    if (!enabled) return;
    let es: EventSource | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let closed = false;

    const connect = () => {
      // 每次重连都重新取：改密码后令牌会更换
      const token = getToken();
      if (!token) return;
      es = new EventSource(`/api/events?token=${encodeURIComponent(token)}`);
      es.onmessage = (m) => {
        let e: ServerEvent;
        try {
          e = JSON.parse(m.data);
        } catch {
          return;
        }
        switch (e.type) {
          case "metric":
            patchLive(qc, e);
            break;
          case "server":
            qc.invalidateQueries({ queryKey: ["servers"] });
            qc.invalidateQueries({ queryKey: ["server", e.server_id] });
            break;
          case "rule":
          case "ports":
            qc.invalidateQueries({ queryKey: ["ports", e.server_id] });
            qc.invalidateQueries({ queryKey: ["server", e.server_id] });
            qc.invalidateQueries({ queryKey: ["dashboard"] });
            if (e.type === "rule") qc.invalidateQueries({ queryKey: ["rulelog", e.server_id, e.port_id] });
            break;
          case "users":
            qc.invalidateQueries({ queryKey: ["users"] });
            qc.invalidateQueries({ queryKey: ["user"] });
            qc.invalidateQueries({ queryKey: ["serverUsers"] });
            break;
          case "resync":
            qc.invalidateQueries();
            break;
        }
      };
      es.onerror = () => {
        es?.close();
        if (!closed) retry = setTimeout(connect, 5000);
      };
      // 重连后补齐断线期间的变化
      es.onopen = () => qc.invalidateQueries({ queryKey: ["servers"] });
    };
    connect();
    return () => {
      closed = true;
      clearTimeout(retry);
      es?.close();
    };
  }, [enabled, qc]);
}
