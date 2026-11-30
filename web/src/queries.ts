import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./api";
import type { Dashboard, Landing, MetricPoint, Port, Server, ServerUser, User, UserRow } from "./types";
import { useToast } from "./ui";

export const useServers = () => useQuery({ queryKey: ["servers"], queryFn: () => api.get<Server[]>("/servers") });
export const useServer = (id: number) => useQuery({ queryKey: ["server", id], queryFn: () => api.get<Server>(`/servers/${id}`) });
export const usePorts = (sid: number) => useQuery({ queryKey: ["ports", sid], queryFn: () => api.get<Port[]>(`/servers/${sid}/ports`) });
export const useServerUsers = (sid: number, enabled = true) =>
  useQuery({ queryKey: ["serverUsers", sid], queryFn: () => api.get<ServerUser[]>(`/servers/${sid}/users`), enabled });
export const useUsers = (enabled = true) => useQuery({ queryKey: ["users"], queryFn: () => api.get<UserRow[]>("/users"), enabled });
export const useUser = (id: number) => useQuery({ queryKey: ["user", id], queryFn: () => api.get<any>(`/users/${id}`) });
export const useDashboard = () => useQuery({ queryKey: ["dashboard"], queryFn: () => api.get<Dashboard>("/dashboard"), refetchInterval: 60_000 });
export const useMetrics = (sid: number, range: string) =>
  useQuery({
    queryKey: ["metrics", sid, range],
    queryFn: () => api.get<{ points: MetricPoint[]; bucket: number }>(`/servers/${sid}/metrics?range=${range}`),
    refetchInterval: 60_000,
  });
export const useLandings = () => useQuery({ queryKey: ["landings"], queryFn: () => api.get<Landing[]>("/landings") });
export const usePublic = () => useQuery({ queryKey: ["public"], queryFn: () => api.get<{ version: string; allow_signup: boolean }>("/public") });
export type { User };

/** 通用变更：成功提示 + 刷新相关缓存 + 失败 toast */
export function useAction<TVars = void, TRes = unknown>(
  fn: (v: TVars) => Promise<TRes>,
  opts: { ok?: string | ((r: TRes) => string); invalidate?: unknown[][]; onSuccess?: (r: TRes, v: TVars) => void } = {},
) {
  const qc = useQueryClient();
  const toast = useToast();
  return useMutation({
    mutationFn: fn,
    onSuccess: (r, v) => {
      opts.invalidate?.forEach((k) => qc.invalidateQueries({ queryKey: k }));
      if (opts.ok) toast.ok(typeof opts.ok === "function" ? opts.ok(r) : opts.ok);
      opts.onSuccess?.(r, v);
    },
    onError: (e) => toast.err(e),
  });
}
