import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api } from "../api";
import { useMe } from "../auth";
import { useAction, useUser } from "../queries";
import { Badge, Button, Empty, ErrorBox, Loading, PageHeader, Panel, useConfirm } from "../ui";
import { IconServer } from "../ui/icons";
import { fmtBytes, fmtDate } from "../util";
import { METHOD_INFO } from "../rules/methods";
import { limitsSummary } from "./Limits";
import { StatStrip } from "./Dashboard";
import { ROLE, UserModal } from "./Users";

export function UserPage() {
  const id = Number(useParams().id);
  const me = useMe();
  const nav = useNavigate();
  const confirm = useConfirm();
  const q = useUser(id);
  const [editing, setEditing] = useState(false);
  const inv = [["users"], ["user", id], ["servers"], ["ports"]];
  const clear = useAction(() => api.put(`/users/${id}`, { clear_rules: true }), { ok: "已清空该用户的端口、转发和用量", invalidate: inv });
  const del = useAction((removeRule: boolean) => api.del(`/users/${id}?remove_rule=${removeRule}`), {
    ok: "用户已删除",
    invalidate: [["users"]],
    onSuccess: () => nav("/users"),
  });

  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const u = q.data!;
  const self = u.id === me.id;

  return (
    <>
      <PageHeader
        crumb={
          <>
            <Link to="/users">用户</Link>
            <span aria-hidden>/</span>
            <span className="text-ink-2">{u.email}</span>
          </>
        }
        title={
          <>
            {u.email}
            <Badge tone={ROLE[u.role].tone}>{ROLE[u.role].label}</Badge>
            {!u.is_active && <Badge tone="bad">已停用</Badge>}
          </>
        }
        desc={`${u.notes ? `${u.notes} · ` : ""}创建于 ${fmtDate(u.created_at * 1000)}`}
        actions={
          me.isSuper && (
            <>
              <Button onClick={() => setEditing(true)}>编辑</Button>
              {!self && (
                <>
                  <Button
                    variant="danger"
                    loading={clear.isPending}
                    onClick={async () => {
                      if (await confirm({ title: `清空 ${u.email} 的所有端口？`, body: "删除该用户端口上的转发、清零流量，并取消所有服务器和端口分配。与其他用户共用的端口只取消分配，转发和流量不动。账号保留。", confirm: "清空", danger: true }))
                        clear.mutate();
                    }}
                  >
                    清空转发
                  </Button>
                  <Button
                    variant="danger"
                    loading={del.isPending}
                    onClick={async () => {
                      const r = await confirm({ title: `删除用户 ${u.email}？`, body: "账号和它的落地会被永久删除。引用这些落地的转发保留当前地址。", confirm: "删除用户", danger: true, checkbox: "同时删除该用户端口上的转发" });
                      if (r) del.mutate(r.checked);
                    }}
                  >
                    删除
                  </Button>
                </>
              )}
            </>
          )
        }
      />

      <StatStrip
        items={[
          { k: "服务器", v: u.server_count },
          { k: "端口", v: u.port_count },
          { k: "下行", v: fmtBytes(u.download_usage) },
          { k: "上行", v: fmtBytes(u.upload_usage) },
        ]}
      />

      <div className="mt-6 flex flex-col gap-4">
        {(u.servers ?? []).length === 0 ? (
          <section className="rounded-box border border-line bg-surface">
            <Empty icon={<IconServer />} title="还没有分配">
              在服务器的端口里选择「分配用户」，或在服务器的「用户」页加入。
            </Empty>
          </section>
        ) : (
          u.servers.map((s: any) => (
            <Panel
              key={s.server_id}
              flush
              title={
                <Link to={`/servers/${s.server_id}`} className="text-ink hover:underline hover:underline-offset-3">
                  {s.name}
                </Link>
              }
              desc={[s.address, `已用 ${fmtBytes(s.download + s.upload)}`, ...limitsSummary(s.config, s.download + s.upload)].join(" · ")}
            >
              {s.ports.length === 0 ? (
                <p className="px-4 py-3 text-[13px] text-muted">这台服务器上没有分配端口。</p>
              ) : (
                <ul>
                  {s.ports.map((p: any) => (
                    <li key={p.port_id} className="border-b border-line last:border-0">
                      <Link
                        to={`/servers/${p.server_id}?port=${p.port_id}`}
                        className="grid grid-cols-[72px_minmax(0,1fr)_auto] items-center gap-4 px-4 py-2.5 text-ink hover:bg-raised/70 hover:no-underline sm:grid-cols-[72px_140px_minmax(0,1fr)_auto]"
                      >
                        <span className="font-mono font-[600]">{p.external_num || p.num}</span>
                        <span className="text-[13px] text-ink-2">{p.method ? METHOD_INFO[p.method]?.label ?? p.method : <span className="text-faint">未设置</span>}</span>
                        <span className="hidden truncate text-[12.5px] text-muted sm:block">{p.notes}</span>
                        <span className="font-mono text-[12px] text-muted">
                          ↓ {fmtBytes(p.download)} ↑ {fmtBytes(p.upload)}
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          ))
        )}
      </div>
      {editing && <UserModal user={u} onClose={() => setEditing(false)} />}
    </>
  );
}
