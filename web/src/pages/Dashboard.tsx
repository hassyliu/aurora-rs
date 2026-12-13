import type { ReactNode } from "react";
import { Link } from "react-router";
import { useMe } from "../auth";
import { useDashboard, useServers } from "../queries";
import { Empty, ErrorBox, Loading, PageHeader, Panel } from "../ui";
import { IconServer } from "../ui/icons";
import { cls, fmtBytes } from "../util";
import { METHOD_INFO } from "../rules/methods";
import { ServerList } from "./serverBits";

const STATUS: [string, string, string][] = [
  ["active", "运行中", "bg-ok"],
  ["applying", "部署中", "bg-info"],
  ["pending", "等待部署", "bg-warn"],
  ["failed", "失败", "bg-bad"],
  ["disabled", "已停用", "bg-line-strong"],
];

/** 一条横向的数字带：用竖线分隔，而不是一排卡片 */
export function StatStrip({ items }: { items: { k: string; v: ReactNode; sub?: ReactNode; tone?: "bad" }[] }) {
  return (
    <div className="grid grid-cols-2 overflow-hidden rounded-box border border-line bg-surface sm:grid-cols-3 lg:grid-flow-col lg:grid-cols-none lg:auto-cols-fr">
      {items.map((it) => (
        <div key={it.k} className="border-b border-r border-line px-4 py-4 last:border-r-0 lg:border-b-0">
          <div className="text-[12px] text-muted">{it.k}</div>
          <div className="mt-1.5 flex items-baseline gap-1.5">
            <span className="text-[24px] font-[600] leading-none tracking-[-0.03em]">{it.v}</span>
            {it.sub && <span className={cls("text-[12px]", it.tone === "bad" ? "text-bad" : "text-muted")}>{it.sub}</span>}
          </div>
        </div>
      ))}
    </div>
  );
}

export function DashboardPage() {
  const me = useMe();
  const d = useDashboard();
  const servers = useServers();
  if (d.isLoading) return <Loading />;
  if (d.error) return <ErrorBox error={d.error} />;
  const x = d.data!;
  const failed = x.rules_by_status?.failed ?? 0;
  const topMax = Math.max(1, ...(x.top_ports ?? []).map((p) => p.total));
  const totalRules = Math.max(1, Object.values(x.rules_by_status ?? {}).reduce((a, b) => a + b, 0));

  return (
    <>
      <PageHeader title="概览" desc={me.isAdmin ? "服务器、转发和流量的当前状态。" : "分配给你的端口和流量用量。"} />

      <StatStrip
        items={[
          { k: "服务器", v: x.online ?? x.servers, sub: x.online !== undefined ? `/ ${x.servers} 在线` : undefined },
          { k: "端口", v: x.ports },
          { k: "转发", v: x.rules, sub: failed > 0 ? `${failed} 个失败` : undefined, tone: failed > 0 ? "bad" : undefined },
          ...(x.users !== undefined ? [{ k: "用户", v: x.users }] : []),
          { k: "累计下行", v: fmtBytes(x.download) },
          { k: "累计上行", v: fmtBytes(x.upload) },
        ]}
      />

      {me.isAdmin && (
        <div className="mt-5 grid gap-5 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
          <Panel title="流量最多的端口" flush>
            {(x.top_ports ?? []).length === 0 ? (
              <p className="p-4 text-muted">还没有产生流量。</p>
            ) : (
              <ol className="py-1.5">
                {x.top_ports!.map((p) => (
                  <li key={p.port_id}>
                    <Link
                      to={`/servers/${p.server_id}?port=${p.port_id}`}
                      className="grid grid-cols-[minmax(0,1fr)_88px] items-center gap-x-4 gap-y-1 px-4 py-2 text-ink transition-colors hover:bg-raised/70 sm:grid-cols-[minmax(0,200px)_minmax(0,1fr)_88px]"
                    >
                      <span className="flex min-w-0 items-baseline gap-2">
                        <span className="font-mono font-[600]">{p.external_num || p.num}</span>
                        <span className="truncate text-[12.5px] text-muted" title={p.notes ?? undefined}>
                          {p.server_name}
                        </span>
                      </span>
                      <span className="order-last col-span-2 h-1.5 overflow-hidden rounded-full bg-sunken sm:order-none sm:col-span-1">
                        <span className="block h-full rounded-full bg-ink" style={{ width: `${(p.total / topMax) * 100}%` }} />
                      </span>
                      <span className="text-right font-mono text-[12.5px] text-ink-2">{fmtBytes(p.total)}</span>
                    </Link>
                  </li>
                ))}
              </ol>
            )}
          </Panel>

          <Panel title="转发">
            {Object.keys(x.rules_by_method ?? {}).length === 0 ? (
              <p className="text-muted">还没有转发规则。</p>
            ) : (
              <>
                <div className="flex h-2 overflow-hidden rounded-full bg-sunken" role="img" aria-label="转发状态分布">
                  {STATUS.map(([k, , c]) => {
                    const n = x.rules_by_status?.[k] ?? 0;
                    return n ? <span key={k} className={c} style={{ width: `${(n / totalRules) * 100}%` }} /> : null;
                  })}
                </div>
                <div className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1 text-[12.5px]">
                  {STATUS.map(([k, label, c]) =>
                    x.rules_by_status?.[k] ? (
                      <span key={k} className="inline-flex items-center gap-1.5 text-ink-2">
                        <i className={cls("size-2 rounded-full", c)} />
                        {label} {x.rules_by_status[k]}
                      </span>
                    ) : null,
                  )}
                </div>
                <ul className="mt-4 grid grid-cols-2 gap-x-6 gap-y-1.5 border-t border-line pt-3.5 text-[13px]">
                  {Object.entries(x.rules_by_method!).map(([m, n]) => (
                    <li key={m} className="flex justify-between gap-2">
                      <span className="truncate text-ink-2">{METHOD_INFO[m]?.label ?? m}</span>
                      <span className="font-mono text-muted">{n}</span>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </Panel>
        </div>
      )}

      <div className="mb-2.5 mt-8 flex items-baseline justify-between">
        <h2>服务器</h2>
        <Link to="/servers" className="text-[13px] text-muted transition-colors hover:text-ink">
          管理服务器
        </Link>
      </div>
      {servers.data && servers.data.length === 0 ? (
        <section className="rounded-box border border-line bg-surface">
          <Empty icon={<IconServer />} title={me.isSuper ? "还没有服务器" : "还没有分配服务器"}>
            {me.isSuper ? "添加第一台服务器后，面板会自动初始化并开始采集监控数据。" : "请联系管理员为你分配端口。"}
          </Empty>
        </section>
      ) : servers.data ? (
        <ServerList servers={servers.data} />
      ) : null}
    </>
  );
}
