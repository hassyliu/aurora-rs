import { useState, type ComponentType } from "react";
import { api } from "../api";
import { useAction } from "../queries";
import type { Port, Server } from "../types";
import { Badge, Button, useConfirm } from "../ui";
import { IconArrowLeft, IconTrash } from "../ui/icons";
import { cls, fmtAgo, portNum } from "../util";
import {
  BrookForm,
  CaddyForm,
  EhcoForm,
  GostForm,
  HaproxyForm,
  IperfForm,
  NodeExporterForm,
  RealmForm,
  ShadowsocksForm,
  SimpleForward,
  WstunnelForm,
  type Cfg,
  type FormProps,
} from "./forms";
import { METHOD_INFO, ruleStatus } from "./methods";
import { V2rayForm, defaultV2ray } from "./V2rayForm";

const FORMS: Record<string, ComponentType<FormProps>> = {
  iptables: SimpleForward,
  socat: SimpleForward,
  tiny_port_mapper: SimpleForward,
  realm: RealmForm,
  ehco: EhcoForm,
  brook: BrookForm,
  wstunnel: WstunnelForm,
  shadowsocks: ShadowsocksForm,
  haproxy: HaproxyForm,
  gost: GostForm,
  iperf: IperfForm,
  caddy: CaddyForm,
  node_exporter: NodeExporterForm,
  v2ray: V2rayForm,
};

/** 方式分组：转发类（可选落地）放在前面 */
const GROUPS: { title: string; methods: string[] }[] = [
  { title: "端口转发（可选择落地）", methods: ["iptables", "gost", "realm", "socat", "tiny_port_mapper", "ehco", "brook", "wstunnel"] },
  { title: "隧道、代理与负载均衡", methods: ["haproxy", "shadowsocks", "v2ray", "caddy"] },
  { title: "工具", methods: ["iperf", "node_exporter"] },
];

function defaults(method: string, port: Port): Cfg {
  return method === "v2ray" ? defaultV2ray() : METHOD_INFO[method]?.defaults(port) ?? {};
}

/** 去掉后端写入的运行时字段，只保留用户配置 */
function editable(cfg: Cfg | undefined): Cfg {
  const { error: _e, remote_ip: _r, ...rest } = cfg ?? {};
  return rest;
}

export function RuleEditor({ server, port, ports, onDone }: { server: Server; port: Port; ports: Port[]; onDone?: () => void }) {
  const rule = port.rule;
  const confirm = useConfirm();
  const [method, setMethod] = useState<string>(rule?.method ?? "");
  const [config, setConfig] = useState<Cfg>(() => (rule ? editable(rule.config) : {}));
  const [picking, setPicking] = useState(!rule);
  const inv = [["ports", server.id], ["server", server.id], ["dashboard"], ["landings"]];

  const save = useAction(
    () => (rule ? api.put(`/servers/${server.id}/ports/${port.id}/rule`, { method, config }) : api.post(`/servers/${server.id}/ports/${port.id}/rule`, { method, config })),
    { ok: rule ? "已保存，正在重新部署" : "已保存，正在部署", invalidate: inv, onSuccess: () => onDone?.() },
  );
  const remove = useAction(() => api.del(`/servers/${server.id}/ports/${port.id}/rule`), {
    ok: "转发已删除",
    invalidate: inv,
    onSuccess: () => {
      setMethod("");
      setConfig({});
      setPicking(true);
    },
  });

  const choose = (m: string) => {
    setMethod(m);
    setConfig(rule && rule.method === m ? editable(rule.config) : defaults(m, port));
    setPicking(false);
  };

  const disabledReason = (m: string): string | null => {
    if (server.config?.[`${m}_disabled`]) return "管理员已禁用";
    if (m === "caddy" && portNum(port) !== 443) return "只能用于 443 端口";
    return null;
  };

  const Form = method ? FORMS[method] : null;
  const st = ruleStatus(rule);

  return (
    <div className="stack">
      {rule && !picking && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Badge tone={st.tone}>{st.label}</Badge>
            <span className="text-[12.5px] text-muted">更新于 {fmtAgo(rule.updated_at)}</span>
          </div>
          <Button
            size="sm"
            variant="ghost"
            className="text-bad"
            loading={remove.isPending}
            onClick={async () => {
              if (await confirm({ title: `删除 ${portNum(port)} 端口的转发？`, body: "服务器上对应的转发服务会被停止并清理，流量统计保留。", confirm: "删除转发", danger: true }))
                remove.mutate();
            }}
          >
            <IconTrash /> 删除转发
          </Button>
        </div>
      )}
      {rule?.status === "failed" && typeof rule.config?.error === "string" && !picking && <div className="err-box">{rule.config.error}</div>}

      {picking ? (
        <div className="stack" style={{ gap: 18 }}>
          <div className="flex items-center justify-between">
            <h2>选择转发方式</h2>
            {method && (
              <Button size="sm" variant="ghost" onClick={() => setPicking(false)}>
                <IconArrowLeft /> 返回
              </Button>
            )}
          </div>
          {GROUPS.map((g) => (
            <section key={g.title}>
              <h3 className="mb-2 text-[12.5px] font-[520] text-muted">{g.title}</h3>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {g.methods.map((m) => {
                  const why = disabledReason(m);
                  return (
                    <button
                      type="button"
                      key={m}
                      disabled={!!why}
                      onClick={() => choose(m)}
                      aria-pressed={m === method}
                      className={cls(
                        "flex flex-col items-start gap-0.5 rounded-box border px-3 py-2.5 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-45",
                        m === method ? "border-ink bg-raised shadow-[0_0_0_1px_var(--ink)]" : "border-line hover:border-line-strong hover:bg-raised",
                      )}
                    >
                      <span className="text-[13.5px] font-[580]">{METHOD_INFO[m].label}</span>
                      <span className="text-[12px] leading-snug text-muted">{why ?? METHOD_INFO[m].desc}</span>
                    </button>
                  );
                })}
              </div>
            </section>
          ))}
        </div>
      ) : (
        Form && (
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate();
            }}
          >
            <div className="flex items-center justify-between rounded-box bg-sunken px-3.5 py-2.5">
              <div>
                <div className="text-[14px] font-[600]">{METHOD_INFO[method]?.label ?? method}</div>
                <div className="text-[12px] text-muted">{METHOD_INFO[method]?.desc}</div>
              </div>
              <Button size="sm" onClick={() => setPicking(true)}>
                更换方式
              </Button>
            </div>
            <Form value={config} set={(patch) => setConfig((c) => ({ ...c, ...patch }))} port={port} ports={ports} server={server} />
            <div className="sticky bottom-0 -mx-5 -mb-4 flex justify-end border-t border-line bg-surface/95 px-5 py-3 backdrop-blur">
              <Button type="submit" variant="primary" loading={save.isPending}>
                {rule ? "保存并重新部署" : "保存并部署"}
              </Button>
            </div>
          </form>
        )
      )}
    </div>
  );
}
