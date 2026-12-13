import { useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { api } from "../api";
import { useMe } from "../auth";
import {
  useAction,
  useMetrics,
  usePorts,
  useServer,
  useServerUsers,
  useUsers,
} from "../queries";
import type { Limits, Port, Server, ServerUser } from "../types";
import {
  Badge,
  Button,
  Dot,
  Empty,
  ErrorBox,
  Field,
  Input,
  KV,
  Loading,
  Menu,
  MenuItem,
  Modal,
  PageHeader,
  Panel,
  Segmented,
  Select,
  Switch,
  Tabs,
  useConfirm,
} from "../ui";
import { AreaChart } from "../ui/Chart";
import {
  IconEdit,
  IconMore,
  IconPlus,
  IconPort,
  IconRefresh,
  IconSearch,
  IconTrash,
  IconUsers,
  IconZap,
} from "../ui/icons";
import {
  cls,
  fmtAgo,
  fmtBps,
  fmtBytes,
  fmtPct,
  fmtUptime,
  hasLimits,
  pct,
} from "../util";
import { METHOD_INFO, METHOD_ORDER, ruleStatus } from "../rules/methods";
import { LimitsEditor, limitsSummary } from "./Limits";
import { AddPortModal, PortDrawer } from "./PortDrawer";
import { BatchBar } from "./PortBatch";
import { StatStrip } from "./Dashboard";
import {
  PortNumber,
  RouteStrip,
  ServerForm,
  liveState,
  ruleTarget,
  systemLine,
} from "./serverBits";

type Tab = "ports" | "monitor" | "users" | "settings";

export function ServerPage() {
  const id = Number(useParams().id);
  const me = useMe();
  const q = useServer(id);
  const [tab, setTab] = useState<Tab>("ports");
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const s = q.data!;
  return (
    <>
      <ServerHeader s={s} />
      <Tabs
        className="mb-5 mt-6"
        value={tab}
        onChange={setTab}
        tabs={[
          { value: "ports", label: "端口", count: s.port_count },
          { value: "monitor", label: "监控" },
          {
            value: "users",
            label: "用户",
            count: s.user_count,
            hidden: !me.isAdmin,
          },
          { value: "settings", label: "设置", hidden: !me.isAdmin },
        ]}
      />
      {tab === "ports" && <PortsTab s={s} />}
      {tab === "monitor" && <MonitorTab s={s} />}
      {tab === "users" && me.isAdmin && <UsersTab s={s} />}
      {tab === "settings" && me.isAdmin && <SettingsTab s={s} />}
    </>
  );
}

function ServerHeader({ s }: { s: Server }) {
  const me = useMe();
  const nav = useNavigate();
  const confirm = useConfirm();
  const [editing, setEditing] = useState(false);
  const st = liveState(s);
  const m = s.live?.metric;
  const inv = [["server", s.id], ["servers"], ["ports", s.id]];
  const connect = useAction(() => api.post(`/servers/${s.id}/connect`), {
    ok: "正在重新连接",
  });
  const sync = useAction(
    () => api.post<{ count: number }>(`/servers/${s.id}/rules/sync`),
    { ok: (r) => `正在重新部署 ${r.count} 条转发`, invalidate: inv },
  );
  const clearAll = useAction(
    () => api.del<{ count: number }>(`/servers/${s.id}/rules`),
    { ok: (r) => `已删除 ${r.count} 条转发`, invalidate: inv },
  );
  const toggle = useAction(
    () => api.put(`/servers/${s.id}`, { is_active: !s.is_active }),
    { ok: s.is_active ? "服务器已停用" : "服务器已启用", invalidate: inv },
  );
  const del = useAction(() => api.del(`/servers/${s.id}`), {
    ok: "服务器已删除",
    invalidate: [["servers"]],
    onSuccess: () => nav("/servers"),
  });
  const err = s.live?.online === false ? s.live.error : s.config?.system?.msg;

  return (
    <>
      <PageHeader
        crumb={
          <>
            <Link to="/servers">服务器</Link>
            <span aria-hidden>/</span>
            <span className="text-ink-2">{s.name}</span>
          </>
        }
        title={
          <>
            {s.name}
            <span className="inline-flex items-center gap-1.5 text-[12.5px] font-normal text-muted">
              <Dot tone={st.tone} pulse={st.tone === "ok"} />
              {st.label}
            </span>
          </>
        }
        desc={
          <>
            <span className="font-mono">{s.address}</span>
            {systemLine(s) && ` · ${systemLine(s)}`}
            {m?.uptime ? ` · 已运行 ${fmtUptime(m.uptime)}` : ""}
          </>
        }
        actions={
          <>
            {me.isAdmin && (
              <Button
                onClick={() => connect.mutate()}
                loading={connect.isPending}
              >
                <IconRefresh /> 重新连接
              </Button>
            )}
            {me.isAdmin && (
              <Menu
                trigger={(t) => (
                  <Button icon onClick={t} aria-label="更多操作">
                    <IconMore />
                  </Button>
                )}
              >
                {(close) => (
                  <>
                    <MenuItem onClick={() => (close(), setEditing(true))}>
                      <IconEdit /> 编辑连接信息
                    </MenuItem>
                    <MenuItem onClick={() => (close(), sync.mutate())}>
                      <IconRefresh /> 重新部署所有转发
                    </MenuItem>
                    <MenuItem onClick={() => (close(), toggle.mutate())}>
                      <IconZap /> {s.is_active ? "停用服务器" : "启用服务器"}
                    </MenuItem>
                    <hr />
                    <MenuItem
                      danger
                      onClick={async () => {
                        close();
                        if (
                          await confirm({
                            title: `删除 ${s.name} 上的所有转发？`,
                            body: "所有端口的转发服务都会被停止并清理，端口本身保留。",
                            confirm: "全部删除",
                            danger: true,
                          })
                        )
                          clearAll.mutate();
                      }}
                    >
                      <IconTrash /> 删除所有转发
                    </MenuItem>
                    {me.isSuper && (
                      <MenuItem
                        danger
                        onClick={async () => {
                          close();
                          if (
                            await confirm({
                              title: `删除服务器 ${s.name}？`,
                              body: "面板会尝试清理服务器上的转发服务和脚本，所有端口、转发和用户分配都会被删除，无法恢复。",
                              confirm: "删除服务器",
                              danger: true,
                            })
                          )
                            del.mutate();
                        }}
                      >
                        <IconTrash /> 删除服务器
                      </MenuItem>
                    )}
                  </>
                )}
              </Menu>
            )}
          </>
        }
      />
      {err && <div className="err-box mb-4">{err}</div>}
      {m && s.live?.online && (
        <StatStrip
          items={[
            { k: "CPU", v: fmtPct(m.cpu), sub: `负载 ${m.load1?.toFixed(2)}` },
            {
              k: "内存",
              v: fmtPct(pct(m.mem_used, m.mem_total)),
              sub: fmtBytes(m.mem_total),
            },
            {
              k: "磁盘",
              v: fmtPct(pct(m.disk_used, m.disk_total)),
              sub: fmtBytes(m.disk_total),
            },
            { k: "下行", v: fmtBps(m.net_rx_bps) },
            { k: "上行", v: fmtBps(m.net_tx_bps) },
            {
              k: "端口累计流量",
              v: fmtBytes(s.usage.download + s.usage.upload),
            },
          ]}
        />
      )}
      {s.limits && hasLimits(s.limits) && (
        <div className="note-box mt-4">
          你在这台服务器上的限制：
          {limitsSummary(s.limits, s.usage.download + s.usage.upload).join(
            "；",
          )}
        </div>
      )}
      <Modal
        open={editing}
        onClose={() => setEditing(false)}
        title={`编辑 ${s.name}`}
        wide
      >
        <ServerForm server={s} onDone={() => setEditing(false)} />
      </Modal>
    </>
  );
}

// ---------------------------------------------------------------- 端口

type StatusFilter = "all" | "active" | "pending" | "failed" | "none";

function PortsTab({ s }: { s: Server }) {
  const me = useMe();
  const q = usePorts(s.id);
  const [params, setParams] = useSearchParams();
  const [adding, setAdding] = useState(false);
  const [filter, setFilter] = useState("");
  const [status, setStatus] = useState<StatusFilter>("all");
  const [sel, setSel] = useState<Set<number>>(() => new Set());
  const [anchor, setAnchor] = useState<number | null>(null);
  const openId = Number(params.get("port")) || null;
  const ports = q.data ?? [];
  const open = ports.find((p) => p.id === openId) ?? null;
  const setOpen = (id: number | null) => {
    const next = new URLSearchParams(params);
    if (id) next.set("port", String(id));
    else next.delete("port");
    setParams(next, { replace: true });
  };

  const match = (p: Port, st: StatusFilter) =>
    st === "all" ||
    (st === "none" && !p.rule) ||
    (st === "pending" &&
      (p.rule?.status === "pending" || p.rule?.status === "applying")) ||
    p.rule?.status === st;

  const list = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return ports.filter((p) => {
      if (!match(p, status)) return false;
      if (!f) return true;
      const t = ruleTarget(p);
      const hay = [
        p.num,
        p.external_num,
        p.notes,
        p.rule?.method,
        t.landing,
        t.addr,
        t.text,
        ...(p.users ?? []).map((u) => u.email),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(f);
    });
  }, [ports, filter, status]);

  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;

  // 已被删除的端口自动从选择中去掉
  const selected = ports.filter((p) => sel.has(p.id));
  const shownSelected = list.filter((p) => sel.has(p.id)).length;
  const allShown = list.length > 0 && shownSelected === list.length;
  const toggleAll = () =>
    setSel((cur) => {
      const next = new Set(cur);
      for (const p of list) {
        if (allShown) next.delete(p.id);
        else next.add(p.id);
      }
      return next;
    });
  // Shift 点击：从上次点击的端口连选到这里
  const toggle = (id: number, shift: boolean) => {
    const idx = list.findIndex((p) => p.id === id);
    const from = anchor === null ? -1 : list.findIndex((p) => p.id === anchor);
    setSel((cur) => {
      const next = new Set(cur);
      const on = !cur.has(id);
      const range = shift && from >= 0 ? list.slice(Math.min(from, idx), Math.max(from, idx) + 1) : list.slice(idx, idx + 1);
      for (const p of range) {
        if (on) next.add(p.id);
        else next.delete(p.id);
      }
      return next;
    });
    setAnchor(id);
  };

  const count = (st: StatusFilter) => ports.filter((p) => match(p, st)).length;

  return (
    <>
      {ports.length === 0 ? (
        <section className="rounded-box border border-line bg-surface">
          <Empty
            icon={<IconPort />}
            title={
              me.isAdmin
                ? "这台服务器还没有端口"
                : "这台服务器上没有分配给你的端口"
            }
            action={
              me.isAdmin && (
                <Button variant="primary" onClick={() => setAdding(true)}>
                  <IconPlus /> 添加端口
                </Button>
              )
            }
          >
            {me.isAdmin
              ? "先添加端口，再为端口选择转发方式和落地。"
              : undefined}
          </Empty>
        </section>
      ) : (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2.5">
            <label className="relative w-full sm:w-64">
              <IconSearch className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-faint" />
              <Input
                className="pl-8"
                placeholder="搜索端口、落地、目标、备注"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                aria-label="搜索端口"
              />
            </label>
            <Segmented
              value={status}
              onChange={setStatus}
              options={[
                { value: "all", label: `全部 ${ports.length}` },
                { value: "active", label: `运行中 ${count("active")}` },
                { value: "pending", label: `部署中 ${count("pending")}` },
                { value: "failed", label: `失败 ${count("failed")}` },
                { value: "none", label: `未设置 ${count("none")}` },
              ]}
            />
            <span className="flex-1" />
            {me.isAdmin && (
              <Button variant="primary" onClick={() => setAdding(true)}>
                <IconPlus /> 添加端口
              </Button>
            )}
          </div>

          {list.length === 0 ? (
            <p className="py-10 text-center text-muted">没有符合条件的端口。</p>
          ) : (
            <ul className="overflow-hidden rounded-box border border-line bg-surface">
              {me.isAdmin && (
                <li className="flex items-center gap-3 border-b border-line bg-sunken/60 px-4 py-2 text-[12.5px] text-muted">
                  <input
                    type="checkbox"
                    className="size-4 cursor-pointer"
                    aria-label="全选当前列表的端口"
                    checked={allShown}
                    ref={(el) => {
                      if (el) el.indeterminate = shownSelected > 0 && !allShown;
                    }}
                    onChange={toggleAll}
                  />
                  <span>
                    {shownSelected > 0
                      ? `已选 ${shownSelected} / ${list.length}`
                      : `全选${filter || status !== "all" ? "筛选出的" : ""} ${list.length} 个端口`}
                    <span className="ml-2 hidden text-faint sm:inline">按住 Shift 可连续选择</span>
                  </span>
                </li>
              )}
              {list.map((p) => (
                <li key={p.id} className="lazy-row flex items-stretch border-b border-line last:border-0">
                  {me.isAdmin && (
                    <label
                      className={cls("flex cursor-pointer items-center pl-4 pr-1", sel.has(p.id) && "bg-raised")}
                      onClick={(e) => {
                        e.preventDefault();
                        toggle(p.id, e.shiftKey);
                      }}
                    >
                      <input
                        type="checkbox"
                        className="pointer-events-none size-4"
                        aria-label={`选择端口 ${p.external_num || p.num}`}
                        checked={sel.has(p.id)}
                        readOnly
                        onKeyDown={(e) => {
                          if (e.key === " ") {
                            e.preventDefault();
                            toggle(p.id, e.shiftKey);
                          }
                        }}
                      />
                    </label>
                  )}
                  <PortRow
                    p={p}
                    admin={me.isAdmin}
                    active={p.id === openId}
                    selected={sel.has(p.id)}
                    onOpen={() => setOpen(p.id)}
                  />
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      {me.isAdmin && selected.length > 0 && (
        <BatchBar s={s} selected={selected} onClear={() => setSel(new Set())} />
      )}
      <PortDrawer
        server={s}
        port={open}
        ports={ports}
        onClose={() => setOpen(null)}
      />
      {me.isAdmin && (
        <AddPortModal
          server={s}
          open={adding}
          onClose={() => setAdding(false)}
          onCreated={(p) => {
            setAdding(false);
            if (p) setOpen(p.id);
          }}
        />
      )}
    </>
  );
}

function PortRow({
  p,
  admin,
  active,
  selected,
  onOpen,
}: {
  p: Port;
  admin: boolean;
  active: boolean;
  selected?: boolean;
  onOpen: () => void;
}) {
  const r = p.rule;
  const st = ruleStatus(r);
  const used = p.usage.download + p.usage.upload;
  const quota = p.config?.quota;
  const expired = !!p.config?.valid_until && p.config.valid_until < Date.now();
  const userCount = p.users?.length ?? 0;
  return (
    <button
      type="button"
      onClick={onOpen}
      aria-label={`端口 ${p.external_num || p.num}，${st.label}`}
      className={cls(
        "grid min-w-0 flex-1 grid-cols-[72px_minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1.5 py-3 pr-4 text-left transition-colors hover:bg-raised/70 md:grid-cols-[84px_minmax(0,1fr)_minmax(0,0.5fr)_200px_20px]",
        admin ? "pl-3" : "pl-4",
        selected && "bg-raised",
        active && "bg-raised",
        !p.is_active && "opacity-55",
      )}
    >
      <PortNumber p={p} className="text-[15px]" />
      <div className="min-w-0">
        <RouteStrip p={p} />
        {p.notes && (
          <div className="mt-0.5 truncate text-[12px] text-muted md:hidden">
            {p.notes}
          </div>
        )}
      </div>
      <div
        className="hidden min-w-0 truncate text-[12.5px] text-muted md:block"
        title={p.notes ?? undefined}
      >
        {p.notes}
      </div>
      <div className="col-start-2 row-start-2 flex min-w-0 flex-wrap items-center gap-1.5 md:col-start-auto md:row-start-auto md:flex-nowrap md:justify-end md:gap-2">
        <span className="font-mono text-[12px] text-ink-2">
          {fmtBytes(used)}
          {quota ? (
            <span className="text-faint"> / {fmtBytes(quota)}</span>
          ) : null}
        </span>
        {(expired ||
          p.throttle ||
          p.config?.egress_limit ||
          p.config?.ingress_limit ||
          (admin && userCount > 0)) && (
          <span className="flex gap-1">
            {expired && <Badge tone="bad">已到期</Badge>}
            {p.throttle ? (
              <Badge tone="bad">已降速</Badge>
            ) : (
              (p.config?.egress_limit || p.config?.ingress_limit) && (
                <Badge>限速</Badge>
              )
            )}
            {admin && userCount > 0 && (
              <Badge
                tone="accent"
                title={p.users!.map((u) => u.email).join("\n")}
              >
                <IconUsers className="size-3" />
                {userCount}
              </Badge>
            )}
          </span>
        )}
      </div>
      <span className="col-start-3 row-start-1 justify-self-end md:col-start-auto md:row-start-auto">
        <Dot
          tone={r ? st.tone : undefined}
          title={st.label}
          pulse={r?.status === "applying"}
        />
      </span>
    </button>
  );
}

// ---------------------------------------------------------------- 监控

const RANGES = [
  { value: "1h", label: "1 小时" },
  { value: "6h", label: "6 小时" },
  { value: "24h", label: "24 小时" },
  { value: "7d", label: "7 天" },
];

function Legend({ items }: { items: [string, string][] }) {
  return (
    <span className="flex gap-3 text-[12px] text-muted">
      {items.map(([label, color]) => (
        <span key={label} className="inline-flex items-center gap-1.5">
          <i className="h-0.5 w-3 rounded-full" style={{ background: color }} />
          {label}
        </span>
      ))}
    </span>
  );
}

function MonitorTab({ s }: { s: Server }) {
  const [range, setRange] = useState("1h");
  const q = useMetrics(s.id, range);
  const pts = q.data?.points ?? [];
  const times = pts.map((p) => p.time);
  const last = pts[pts.length - 1];
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <span className="text-[12.5px] text-muted">
          {s.live?.last_seen
            ? `最近采集 ${fmtAgo(s.live.last_seen)}`
            : "还没有采集到数据"}
        </span>
        <Segmented value={range} onChange={setRange} options={RANGES} />
      </div>
      {q.isLoading ? (
        <Loading />
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel
            title="CPU"
            actions={<Legend items={[["使用率", "var(--accent)"]]} />}
          >
            <AreaChart
              times={times}
              series={[
                {
                  label: "CPU",
                  color: "var(--accent)",
                  values: pts.map((p) => p.cpu),
                },
              ]}
              format={(v) => `${Math.round(v)}%`}
              max={100}
            />
          </Panel>
          <Panel
            title="网络"
            actions={
              <Legend
                items={[
                  ["下行", "var(--accent)"],
                  ["上行", "var(--violet)"],
                ]}
              />
            }
          >
            <AreaChart
              times={times}
              series={[
                {
                  label: "下行",
                  color: "var(--accent)",
                  values: pts.map((p) => p.net_rx_bps),
                },
                {
                  label: "上行",
                  color: "var(--violet)",
                  values: pts.map((p) => p.net_tx_bps),
                },
              ]}
              format={fmtBps}
            />
          </Panel>
          <Panel
            title="内存"
            actions={
              <Legend
                items={[
                  ["内存", "var(--accent)"],
                  ["Swap", "var(--violet)"],
                ]}
              />
            }
          >
            <AreaChart
              times={times}
              series={[
                {
                  label: "内存",
                  color: "var(--accent)",
                  values: pts.map((p) => pct(p.mem_used, p.mem_total)),
                },
                {
                  label: "Swap",
                  color: "var(--violet)",
                  values: pts.map((p) => pct(p.swap_used, p.swap_total)),
                },
              ]}
              format={(v) => `${Math.round(v)}%`}
              max={100}
            />
          </Panel>
          <Panel
            title="负载"
            actions={
              last ? (
                <span className="text-[12px] text-muted">
                  磁盘 {fmtBytes(last.disk_used)} / {fmtBytes(last.disk_total)}
                </span>
              ) : undefined
            }
          >
            <AreaChart
              times={times}
              series={[
                {
                  label: "1 分钟负载",
                  color: "var(--accent)",
                  values: pts.map((p) => p.load1),
                },
              ]}
              format={(v) => v.toFixed(v < 10 ? 1 : 0)}
            />
          </Panel>
        </div>
      )}
    </>
  );
}

// ---------------------------------------------------------------- 服务器用户

function UsersTab({ s }: { s: Server }) {
  const q = useServerUsers(s.id);
  const users = useUsers();
  const confirm = useConfirm();
  const [uid, setUid] = useState("");
  const [edit, setEdit] = useState<ServerUser | null>(null);
  const inv = [
    ["serverUsers", s.id],
    ["server", s.id],
    ["users"],
    ["ports", s.id],
  ];
  const add = useAction(
    (id: number) => api.post(`/servers/${s.id}/users`, { user_id: id }),
    { ok: "用户已加入", invalidate: inv, onSuccess: () => setUid("") },
  );
  const remove = useAction(
    (id: number) => api.del(`/servers/${s.id}/users/${id}`),
    { ok: "已移出用户", invalidate: inv },
  );
  const assigned = new Set((q.data ?? []).map((u) => u.user_id));
  const candidates = (users.data ?? []).filter(
    (u) => !assigned.has(u.id) && u.is_active,
  );

  return (
    <>
      <div className="mb-4 flex max-w-xl gap-2">
        <Select
          value={uid}
          onChange={(e) => setUid(e.target.value)}
          aria-label="选择用户"
          options={[
            { value: "", label: "选择用户加入这台服务器" },
            ...candidates.map((u) => ({
              value: u.id,
              label: u.notes ? `${u.email}（${u.notes}）` : u.email,
            })),
          ]}
        />
        <Button
          variant="primary"
          disabled={!uid}
          loading={add.isPending}
          onClick={() => add.mutate(Number(uid))}
        >
          加入
        </Button>
      </div>
      {q.isLoading ? (
        <Loading />
      ) : (q.data ?? []).length === 0 ? (
        <section className="rounded-box border border-line bg-surface">
          <Empty icon={<IconUsers />} title="还没有用户">
            给用户分配端口时会自动加入；也可以在这里先加入，再设置整机的到期和流量配额。
          </Empty>
        </section>
      ) : (
        <div
          className="overflow-x-auto rounded-box border border-line bg-surface"
          role="region"
          aria-label="服务器用户"
          tabIndex={0}
        >
          <table className="w-full min-w-[640px] border-collapse text-[13.5px]">
            <thead>
              <tr className="border-b border-line text-left text-[12px] text-muted [&>th]:px-4 [&>th]:py-2 [&>th]:font-[520]">
                <th>用户</th>
                <th>端口</th>
                <th className="text-right">已用流量</th>
                <th>限制</th>
                <th>
                  <span className="sr-only">操作</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {q.data!.map((u) => (
                <tr
                  key={u.user_id}
                  className="border-b border-line last:border-0 [&>td]:px-4 [&>td]:py-2.5"
                >
                  <td>
                    <Link
                      to={`/users/${u.user_id}`}
                      className="font-[560] text-ink hover:underline hover:underline-offset-3"
                    >
                      {u.email}
                    </Link>
                    {(u.notes || u.user_notes) && (
                      <div className="text-[12px] text-muted">
                        {u.notes || u.user_notes}
                      </div>
                    )}
                  </td>
                  <td className="font-mono">{u.port_count}</td>
                  <td className="text-right font-mono text-[12.5px]">
                    {fmtBytes(u.download + u.upload)}
                  </td>
                  <td className="text-[12.5px]">
                    {limitsSummary(u.config, u.download + u.upload).join(
                      "；",
                    ) || <span className="text-faint">不限</span>}
                  </td>
                  <td className="whitespace-nowrap text-right">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setEdit(u)}
                    >
                      设置限制
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="text-bad"
                      onClick={async () => {
                        if (
                          await confirm({
                            title: `把 ${u.email} 移出 ${s.name}？`,
                            body: "同时取消该用户在这台服务器上的所有端口分配（转发保留）。",
                            confirm: "移出",
                            danger: true,
                          })
                        )
                          remove.mutate(u.user_id);
                      }}
                    >
                      移出
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {edit && <ServerUserModal s={s} u={edit} onClose={() => setEdit(null)} />}
    </>
  );
}

function ServerUserModal({
  s,
  u,
  onClose,
}: {
  s: Server;
  u: ServerUser;
  onClose: () => void;
}) {
  const [limits, setLimits] = useState<Limits>(u.config ?? {});
  const [notes, setNotes] = useState(u.notes ?? "");
  const save = useAction(
    () =>
      api.put(`/servers/${s.id}/users/${u.user_id}`, {
        config: limits,
        notes: notes || null,
      }),
    {
      ok: "限制已保存",
      invalidate: [["serverUsers", s.id]],
      onSuccess: onClose,
    },
  );
  return (
    <Modal
      open
      onClose={onClose}
      title={`${u.email} 在 ${s.name} 的限制`}
      footer={
        <>
          <Button onClick={onClose}>取消</Button>
          <Button
            variant="primary"
            loading={save.isPending}
            onClick={() => save.mutate()}
          >
            保存限制
          </Button>
        </>
      }
    >
      <div className="stack">
        <p className="text-[13px] text-muted">
          对该用户在这台服务器上的所有端口合计生效。已用{" "}
          {fmtBytes(u.download + u.upload)}。
        </p>
        <LimitsEditor value={limits} onChange={setLimits} />
        <Field label="备注">
          <Input value={notes} onChange={(e) => setNotes(e.target.value)} />
        </Field>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- 设置

function SettingsTab({ s }: { s: Server }) {
  const me = useMe();
  const sys = s.config?.system ?? {};
  const confirm = useConfirm();
  const [disabled, setDisabled] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(
      METHOD_ORDER.map((m) => [m, !!s.config?.[`${m}_disabled`]]),
    ),
  );
  const dirty = METHOD_ORDER.some(
    (m) => disabled[m] !== !!s.config?.[`${m}_disabled`],
  );
  const save = useAction(
    () =>
      api.put(
        `/servers/${s.id}/config`,
        Object.fromEntries(
          METHOD_ORDER.map((m) => [`${m}_disabled`, disabled[m]]),
        ),
      ),
    {
      ok: "已保存",
      invalidate: [["server", s.id], ["servers"]],
    },
  );
  const firewallOff = s.config?.disable_firewall === true;
  const saveFirewall = useAction(
    (v: boolean) =>
      api.put(`/servers/${s.id}/config`, { disable_firewall: v }),
    {
      ok: "已保存",
      invalidate: [["server", s.id], ["servers"]],
    },
  );
  const resetKey = useAction(
    () => api.put(`/servers/${s.id}`, { reset_host_key: true }),
    {
      ok: "主机密钥已重置，正在重新连接",
      invalidate: [["server", s.id], ["servers"]],
    },
  );
  const toolKey = (m: string) => METHOD_INFO[m].tool ?? m;
  const versions = METHOD_ORDER.filter(
    (m) => typeof s.config?.[toolKey(m)] === "string" && s.config[toolKey(m)],
  );

  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <Panel
        title="允许的转发方式"
        desc="关闭后，这台服务器上不能再新建该方式的转发（已有的不受影响）。"
        actions={
          <Button
            variant="primary"
            size="sm"
            disabled={!dirty}
            loading={save.isPending}
            onClick={() => save.mutate()}
          >
            保存
          </Button>
        }
      >
        <div className="grid grid-cols-2 gap-x-4 gap-y-3">
          {METHOD_ORDER.map((m) => (
            <Switch
              key={m}
              checked={!disabled[m]}
              onChange={(v) => setDisabled({ ...disabled, [m]: !v })}
              label={METHOD_INFO[m].label}
            />
          ))}
        </div>
      </Panel>
      <Panel
        title="系统防火墙"
        desc="面板默认不改动服务器自带的防火墙。"
      >
        <div className="stack">
          <Switch
            checked={firewallOff}
            onChange={async (v) => {
              if (
                v &&
                !(await confirm({
                  title: `关闭 ${s.name} 的系统防火墙？`,
                  body: "会停止并禁用 firewalld / ufw，服务器上原来被它拦住的端口会直接暴露到公网。之后关掉这个开关不会自动恢复防火墙。",
                  confirm: "关闭防火墙",
                  danger: true,
                }))
              )
                return;
              saveFirewall.mutate(v);
            }}
            label="由面板关闭系统防火墙"
          />
          {sys.firewall && !firewallOff && (
            <div className="note-box">
              检测到 {sys.firewall} 正在运行。转发不通时，请先在防火墙里放行转发用到的端口。
            </div>
          )}
        </div>
      </Panel>
      <Panel title="服务器信息">
        <KV
          items={[
            [
              "SSH",
              <span className="font-mono text-[12.5px]">
                {s.ssh_user}@{s.ssh_host}:{s.ssh_port}
              </span>,
            ],
            [
              "认证",
              [
                s.has_ssh_key && "私钥",
                s.has_ssh_password && "密码",
                s.has_sudo_password && "sudo 密码",
              ]
                .filter(Boolean)
                .join("、") || "全局密钥",
            ],
            [
              "系统",
              [
                sys.distribution,
                sys.distribution_version,
                sys.distribution_release,
              ]
                .filter(Boolean)
                .join(" ") || "-",
            ],
            ["架构", sys.architecture ?? "-"],
            ["内核", sys.kernel ?? "-"],
            [
              "已装工具",
              versions.length
                ? versions
                    .map((m) => `${METHOD_INFO[m].label} ${s.config[toolKey(m)]}`)
                    .join("，")
                : "-",
            ],
            [
              "脚本版本",
              <span className="font-mono text-[12.5px]">
                {s.config?.init ?? "未初始化"}
              </span>,
            ],
            [
              "主机密钥",
              typeof s.config?.host_key === "string" ? (
                <div className="flex flex-col items-start gap-2">
                  <span className="break-all font-mono text-[12px]">
                    {s.config.host_key}
                  </span>
                  {me.isSuper && (
                    <Button
                      size="sm"
                      loading={resetKey.isPending}
                      onClick={async () => {
                        if (
                          await confirm({
                            title: `重置 ${s.name} 的主机密钥？`,
                            body: "只在确认服务器重装过系统时操作。重置后下次连接会重新记录新的密钥。如果服务器没有重装却提示密钥变化，可能是连接被人劫持，不要重置。",
                            confirm: "重置",
                            danger: true,
                          })
                        )
                          resetKey.mutate();
                      }}
                    >
                      重置主机密钥
                    </Button>
                  )}
                </div>
              ) : (
                <span className="text-muted">首次连接时记录</span>
              ),
            ],
          ]}
        />
      </Panel>
    </div>
  );
}
