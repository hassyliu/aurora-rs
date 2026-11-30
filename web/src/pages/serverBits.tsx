import { useMe } from "../auth";
import { useState } from "react";
import { Link } from "react-router";
import { api } from "../api";
import type { Port, Server } from "../types";
import { useAction } from "../queries";
import {
  Badge,
  Button,
  Dot,
  Field,
  Input,
  Meter,
  NumberInput,
  Textarea,
  type Tone,
} from "../ui";
import { IconLanding } from "../ui/icons";
import { cls, fmtAgo, fmtBps, fmtBytes, fmtPct, pct, portNum } from "../util";
import { METHOD_INFO, ruleStatus, ruleSummary } from "../rules/methods";
import { hostPort } from "../rules/LandingTarget";

export function liveState(s: Server): { tone: Tone; label: string } {
  if (!s.is_active) return { tone: undefined, label: "已停用" };
  if (s.live?.online === true) return { tone: "ok", label: "在线" };
  if (s.live?.online === false) return { tone: "bad", label: "离线" };
  if (s.config?.system?.msg) return { tone: "bad", label: "连接失败" };
  return { tone: "warn", label: "等待连接" };
}

export function systemLine(s: Server): string {
  const sys = s.config?.system;
  if (!sys) return "";
  return [
    sys.distribution &&
      `${sys.distribution} ${sys.distribution_version ?? ""}`.trim(),
    sys.architecture,
  ]
    .filter(Boolean)
    .join(" / ");
}

// ---------------------------------------------------------------- 服务器列表（行）

export function ServerList({ servers }: { servers: Server[] }) {
  return (
    <div className="overflow-hidden rounded-box border border-line bg-surface">
      <div className="hidden grid-cols-[minmax(0,1.6fr)_repeat(3,minmax(0,0.8fr))_minmax(0,1.1fr)_minmax(0,0.9fr)] gap-5 border-b border-line px-4 py-2 text-[12px] text-muted lg:grid">
        <span>服务器</span>
        <span>CPU</span>
        <span>内存</span>
        <span>磁盘</span>
        <span>实时网速</span>
        <span className="text-right">端口 · 累计流量</span>
      </div>
      <ul>
        {servers.map((s) => (
          <li key={s.id} className="border-b border-line last:border-0">
            <ServerRow s={s} />
          </li>
        ))}
      </ul>
    </div>
  );
}

function ServerRow({ s }: { s: Server }) {
  const m = s.live?.metric;
  const st = liveState(s);
  const live = !!(m && s.live?.online);
  const err = s.live?.online === false ? s.live.error : s.config?.system?.msg;
  return (
    <Link
      to={`/servers/${s.id}`}
      className="grid grid-cols-1 gap-x-5 gap-y-2.5 px-4 py-3 text-ink transition-colors hover:bg-raised/70 hover:no-underline sm:grid-cols-3 lg:grid-cols-[minmax(0,1.6fr)_repeat(3,minmax(0,0.8fr))_minmax(0,1.1fr)_minmax(0,0.9fr)] lg:items-center"
    >
      <div className="min-w-0 sm:col-span-3 lg:col-span-1">
        <div className="flex items-center gap-2">
          <Dot tone={st.tone} title={st.label} />
          <span className="truncate font-[580]">{s.name}</span>
          {!s.is_active && <Badge>已停用</Badge>}
        </div>
        <div className="mt-0.5 truncate pl-4 text-[12px] text-muted">
          <span className="font-mono">{s.address}</span>
          {systemLine(s) && <span> · {systemLine(s)}</span>}
        </div>
      </div>
      {live ? (
        <>
          <Gauge label="CPU" value={m!.cpu} />
          <Gauge
            label="内存"
            value={pct(m!.mem_used, m!.mem_total)}
            title={`${fmtBytes(m!.mem_used)} / ${fmtBytes(m!.mem_total)}`}
          />
          <Gauge
            label="磁盘"
            value={pct(m!.disk_used, m!.disk_total)}
            title={`${fmtBytes(m!.disk_used)} / ${fmtBytes(m!.disk_total)}`}
          />
          <div className="flex gap-3 font-mono text-[12px] text-ink-2 sm:col-span-2 lg:col-span-1">
            <span title="下行">↓ {fmtBps(m!.net_rx_bps)}</span>
            <span title="上行" className="text-muted">
              ↑ {fmtBps(m!.net_tx_bps)}
            </span>
          </div>
        </>
      ) : (
        <div
          className={cls(
            "truncate text-[12.5px] sm:col-span-2 lg:col-span-4",
            err ? "text-bad" : "text-muted",
          )}
          title={err ?? undefined}
        >
          {err ?? (s.is_active ? "等待第一次监控数据…" : "服务器已停用")}
          {s.live?.last_seen && s.live.online === false && (
            <span className="text-muted">
              {" "}
              · 最后在线 {fmtAgo(s.live.last_seen)}
            </span>
          )}
        </div>
      )}
      <div className="text-[12.5px] text-muted lg:text-right">
        {s.port_count} 端口 · {fmtBytes(s.usage.download + s.usage.upload)}
      </div>
    </Link>
  );
}

function Gauge({
  label,
  value,
  title,
}: {
  label: string;
  value: number;
  title?: string;
}) {
  return (
    <div className="min-w-0" title={title}>
      <div className="mb-1 flex items-baseline justify-between text-[12px]">
        <span className="text-muted lg:hidden">{label}</span>
        <span className="font-mono text-ink-2">{fmtPct(value)}</span>
      </div>
      <Meter value={value} />
    </div>
  );
}

// ---------------------------------------------------------------- 路线条：入口 → 方式 → 目标

const FORWARD = new Set([
  "iptables",
  "socat",
  "tiny_port_mapper",
  "realm",
  "ehco",
]);

/** 规则的目标：转发类返回地址（以及引用的落地名称），其他方式返回摘要文字 */
export function ruleTarget(p: Port): {
  landing?: string;
  addr?: string;
  text?: string;
} {
  const r = p.rule;
  if (!r) return {};
  const c = r.config ?? {};
  const fwd =
    FORWARD.has(r.method) ||
    (r.method === "brook" &&
      (c.command === "relay" || String(c.command).endsWith("client"))) ||
    (r.method === "wstunnel" && c.client_type === "client");
  if (fwd && c.remote_address)
    return {
      landing: r.landing?.name,
      addr: hostPort(c.remote_address, c.remote_port),
    };
  return { text: ruleSummary(r, p) };
}

export function RouteStrip({ p, compact }: { p: Port; compact?: boolean }) {
  const r = p.rule;
  if (!r) return <span className="text-[13px] text-faint">未设置转发</span>;
  const t = ruleTarget(p);
  const st = ruleStatus(r);
  return (
    <div className="flex min-w-0 items-center gap-2">
      <span
        className={cls(
          "flex-none rounded-[5px] border px-1.5 text-[12px] leading-5",
          st.tone === "bad"
            ? "border-bad/40 text-bad"
            : "border-line-strong text-ink-2",
        )}
      >
        {METHOD_INFO[r.method]?.label ?? r.method}
      </span>
      {t.addr ? (
        <>
          <span
            className={cls(
              "route-line",
              r.status === "active" && "live",
              compact ? "max-w-10" : "max-w-20",
            )}
            aria-hidden
          />
          <span className="flex min-w-0 items-center gap-1.5">
            {t.landing && (
              <span className="inline-flex min-w-0 items-center gap-1 text-[13px] font-[560] text-ink">
                <IconLanding className="size-3.5 flex-none text-muted" />
                <span className="truncate">{t.landing}</span>
              </span>
            )}
            <span
              className={cls(
                "truncate font-mono text-[12px]",
                t.landing ? "text-muted" : "text-ink-2",
              )}
            >
              {t.addr}
            </span>
          </span>
        </>
      ) : (
        <span className="truncate text-[12.5px] text-muted">{t.text}</span>
      )}
    </div>
  );
}

export function PortNumber({ p, className }: { p: Port; className?: string }) {
  return (
    <span className={cls("font-mono font-[600] tracking-tight", className)}>
      {portNum(p)}
      {p.external_num && (
        <span className="ml-1 text-[11px] font-normal text-faint">
          →{p.num}
        </span>
      )}
    </span>
  );
}

// ---------------------------------------------------------------- 服务器表单

export interface ServerFormValues {
  name: string;
  address: string;
  ssh_host: string;
  ssh_port: number | "";
  ssh_user: string;
  ssh_password: string;
  sudo_password: string;
  ssh_key: string;
}

export function ServerForm({
  server,
  onDone,
}: {
  server?: Server;
  onDone: (id?: number) => void;
}) {
  // 修改已有服务器的 SSH 地址 / 端口只允许超级管理员（后端同样限制）
  const me = useMe();
  const lockTarget = !!server && !me.isSuper;
  const [v, setV] = useState<ServerFormValues>({
    name: server?.name ?? "",
    address: server?.address ?? "",
    ssh_host: server?.ssh_host ?? "",
    ssh_port: server?.ssh_port ?? 22,
    ssh_user: server?.ssh_user ?? "root",
    ssh_password: "",
    sudo_password: "",
    ssh_key: "",
  });
  const [clear, setClear] = useState({
    ssh_password: false,
    sudo_password: false,
    ssh_key: false,
  });
  const set =
    (k: keyof ServerFormValues) => (e: { target: { value: string } }) =>
      setV({ ...v, [k]: e.target.value });

  const save = useAction(
    async () => {
      if (!server) {
        return api.post<{ id: number }>("/servers", {
          ...v,
          ssh_host: v.ssh_host || null,
          ssh_port: v.ssh_port || 22,
        });
      }
      const body: Record<string, unknown> = {
        name: v.name,
        address: v.address,
        ssh_user: v.ssh_user || "root",
      };
      if (!lockTarget) {
        body.ssh_host = v.ssh_host || v.address;
        body.ssh_port = v.ssh_port || 22;
      }
      for (const k of ["ssh_password", "sudo_password", "ssh_key"] as const) {
        if (clear[k]) body[k] = null;
        else if (v[k]) body[k] = v[k];
      }
      await api.put(`/servers/${server.id}`, body);
      return { id: server.id };
    },
    {
      ok: server ? "服务器已保存，正在重新连接" : "服务器已添加，正在初始化",
      invalidate: [["servers"], ["server"]],
      onSuccess: (r) => onDone(r.id),
    },
  );

  const secret = (
    k: "ssh_password" | "sudo_password" | "ssh_key",
    has?: boolean,
  ) =>
    server && has ? (
      <label className="row text-[12px] text-muted">
        <input
          type="checkbox"
          checked={clear[k]}
          onChange={(e) => setClear({ ...clear, [k]: e.target.checked })}
        />
        已设置，勾选以清除（留空保持不变）
      </label>
    ) : null;

  return (
    <form
      id="server-form"
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <div className="grid2">
        <Field label="名称">
          <Input
            required
            data-autofocus
            value={v.name}
            onChange={set("name")}
            placeholder="例如：香港 01"
          />
        </Field>
        <Field label="对外地址" hint="用户连接的 IP 或域名">
          <Input
            required
            className="font-mono"
            value={v.address}
            onChange={set("address")}
            placeholder="1.2.3.4"
          />
        </Field>
      </div>
      <fieldset className="stack rounded-box border border-line p-3.5 pt-2">
        <legend className="px-1 text-[12.5px] font-[560] text-ink-2">
          SSH 连接
        </legend>
        <div className="grid3">
          <Field
            label="地址"
            hint={lockTarget ? "只有超级管理员可以修改" : "留空使用对外地址"}
          >
            <Input
              className="font-mono"
              value={v.ssh_host}
              onChange={set("ssh_host")}
              placeholder={v.address || "同对外地址"}
              disabled={lockTarget}
            />
          </Field>
          <Field label="端口">
            <NumberInput
              value={v.ssh_port}
              onChange={(n) => setV({ ...v, ssh_port: n })}
              disabled={lockTarget}
            />
          </Field>
          <Field label="用户">
            <Input value={v.ssh_user} onChange={set("ssh_user")} />
          </Field>
        </div>
        <div className="grid2">
          <Field label="密码">
            <Input
              type="password"
              autoComplete="new-password"
              value={v.ssh_password}
              onChange={set("ssh_password")}
              disabled={clear.ssh_password}
            />
            {secret("ssh_password", server?.has_ssh_password)}
          </Field>
          <Field
            label="sudo 密码"
            hint={
              v.ssh_user === "root"
                ? "root 用户不需要"
                : "非 root 用户执行 sudo 时使用"
            }
          >
            <Input
              type="password"
              autoComplete="new-password"
              value={v.sudo_password}
              onChange={set("sudo_password")}
              disabled={clear.sudo_password}
            />
            {secret("sudo_password", server?.has_sudo_password)}
          </Field>
        </div>
        <Field label="私钥" hint="可选。不填时依次尝试密码和面板的全局密钥">
          <Textarea
            code
            rows={4}
            value={v.ssh_key}
            onChange={set("ssh_key")}
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            disabled={clear.ssh_key}
          />
          {secret("ssh_key", server?.has_ssh_key)}
        </Field>
      </fieldset>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <Button onClick={() => onDone()}>取消</Button>
        <Button type="submit" variant="primary" loading={save.isPending}>
          {server ? "保存" : "添加服务器"}
        </Button>
      </div>
    </form>
  );
}
