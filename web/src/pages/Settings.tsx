import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { useAction } from "../queries";
import { ErrorBox, KV, Loading, PageHeader, Panel, Switch } from "../ui";

interface Settings {
  allow_signup: boolean;
  runtime: {
    version: string;
    traffic_interval: number;
    ddns_interval: number;
    metrics_interval: number;
    metrics_retention_days: number;
    tools_base_url: string;
    dns_server: string | null;
    data_dir: string;
    global_ssh_key: string | null;
  };
}

const env = (n: string) => <span className="ml-1.5 font-mono text-[11.5px] text-faint">{n}</span>;

export function SettingsPage() {
  const q = useQuery({ queryKey: ["settings"], queryFn: () => api.get<Settings>("/settings") });
  const save = useAction((allow_signup: boolean) => api.put("/settings", { allow_signup }), { ok: "已保存", invalidate: [["settings"], ["public"]] });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const s = q.data!;
  const r = s.runtime;
  return (
    <>
      <PageHeader title="系统设置" desc="运行参数通过启动参数或环境变量修改，重启后生效。" />
      <div className="flex max-w-3xl flex-col gap-5">
        <Panel>
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-[14px]">开放注册</h2>
              <p className="mt-0.5 text-[12.5px] text-muted">开启后登录页会显示注册入口，新用户默认没有任何端口。</p>
            </div>
            <Switch checked={s.allow_signup} disabled={save.isPending} onChange={(v) => save.mutate(v)} label={<span className="sr-only">开放注册</span>} />
          </div>
        </Panel>
        <Panel title="运行参数" actions={<span className="text-[12px] text-muted">版本 {r.version}</span>}>
          <KV
            items={[
              ["数据目录", <span className="font-mono text-[12.5px]">{r.data_dir}</span>],
              ["流量统计间隔", <>{r.traffic_interval} 秒{env("AURORA_TRAFFIC_INTERVAL")}</>],
              ["DDNS 检查间隔", <>{r.ddns_interval} 秒{env("AURORA_DDNS_INTERVAL")}</>],
              ["监控采集间隔", <>{r.metrics_interval} 秒{env("AURORA_METRICS_INTERVAL")}</>],
              ["监控数据保留", <>{r.metrics_retention_days} 天{env("AURORA_METRICS_RETENTION_DAYS")}</>],
              ["自定义 DNS", r.dns_server ?? "未设置（使用 DoH 与系统解析）"],
              ["全局 SSH 密钥", <span className="font-mono text-[12.5px]">{r.global_ssh_key ?? "未找到"}</span>],
              ["工具下载地址", <span className="break-all font-mono text-[12px]">{r.tools_base_url}</span>],
            ]}
          />
        </Panel>
      </div>
    </>
  );
}
