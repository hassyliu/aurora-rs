import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { useMe } from "../auth";
import { useAction, useUsers } from "../queries";
import type { Limits, Port, Server } from "../types";
import { Button, Empty, Field, Input, Loading, Modal, NumberInput, Segmented, Select, Switch, Tabs, Textarea, useConfirm } from "../ui";
import { IconRefresh, IconTrash, IconUsers } from "../ui/icons";
import { cls, fmtAgo, fmtBytes, portNum } from "../util";
import { RuleEditor } from "../rules/RuleEditor";
import { LimitsEditor, limitsSummary } from "./Limits";
import { RouteStrip } from "./serverBits";

type Tab = "rule" | "port" | "users" | "log";

export function PortDrawer({ server, port, ports, onClose }: { server: Server; port: Port | null; ports: Port[]; onClose: () => void }) {
  const me = useMe();
  const [tab, setTab] = useState<Tab>("rule");
  const open = !!port;
  return (
    <Modal
      open={open}
      onClose={onClose}
      drawer
      title={
        port && (
          <span className="flex items-baseline gap-2.5">
            <span className="font-mono text-[18px] font-[650] tracking-tight">{portNum(port)}</span>
            <span className="text-[12.5px] font-normal text-muted">{port.external_num ? `端口 · 实际监听 ${port.num}` : "端口"}</span>
          </span>
        )
      }
      head={
        port && (
          <>
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 pb-1">
              <div className="min-w-[200px] flex-1">
                <RouteStrip p={port} compact />
              </div>
              <span className="font-mono text-[12px] text-muted">
                ↓ {fmtBytes(port.usage.download)} ↑ {fmtBytes(port.usage.upload)}
              </span>
            </div>
            {limitsSummary(port.config, port.usage.download + port.usage.upload).length > 0 && (
              <p className="pb-1 text-[12px] text-muted">{limitsSummary(port.config, port.usage.download + port.usage.upload).join(" · ")}</p>
            )}
            {port.throttle && (
              <p className="pb-1 text-[12px] text-bad">
                因到期或超额，当前临时限速：{limitsSummary(port.throttle).join(" · ")}。清零流量、提高配额或延期后自动恢复。
              </p>
            )}
            {!port.is_active && <p className="pb-1 text-[12px] text-muted">端口已停用，重新启用后会自动部署转发。</p>}
            <Tabs
              className="-mb-px mt-1 border-b-0"
              value={tab}
              onChange={setTab}
              tabs={[
                { value: "rule", label: "转发" },
                { value: "port", label: me.isAdmin ? "端口设置" : "备注" },
                { value: "users", label: "分配用户", count: port.users?.length, hidden: !me.isAdmin },
                { value: "log", label: "部署日志", hidden: !port.rule },
              ]}
            />
          </>
        )
      }
    >
      {port && (
        <div key={port.id}>
          {tab === "rule" && <RuleEditor key={`${port.id}-${port.rule?.id ?? "new"}`} server={server} port={port} ports={ports} />}
          {tab === "port" && (me.isAdmin ? <PortSettings server={server} port={port} onDeleted={onClose} /> : <PortNotes server={server} port={port} />)}
          {tab === "users" && me.isAdmin && <PortUsers server={server} port={port} />}
          {tab === "log" && port.rule && <RuleLog server={server} port={port} />}
        </div>
      )}
    </Modal>
  );
}

function PortNotes({ server, port }: { server: Server; port: Port }) {
  const [notes, setNotes] = useState(port.notes ?? "");
  const save = useAction(() => api.put(`/servers/${server.id}/ports/${port.id}`, { notes }), { ok: "备注已保存", invalidate: [["ports", server.id]] });
  return (
    <div className="stack">
      <Field label="备注">
        <Textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} />
      </Field>
      <div>
        <Button variant="primary" loading={save.isPending} onClick={() => save.mutate()}>
          保存备注
        </Button>
      </div>
    </div>
  );
}

function PortSettings({ server, port, onDeleted }: { server: Server; port: Port; onDeleted: () => void }) {
  const confirm = useConfirm();
  const [ext, setExt] = useState<number | "">(port.external_num ?? "");
  const [notes, setNotes] = useState(port.notes ?? "");
  const [active, setActive] = useState(port.is_active);
  const [limits, setLimits] = useState<Limits>(port.config ?? {});
  const inv = [["ports", server.id], ["server", server.id], ["dashboard"]];

  const save = useAction(() => api.put(`/servers/${server.id}/ports/${port.id}`, { external_num: ext === "" ? null : ext, notes: notes || null, is_active: active, config: limits }), {
    ok: "端口设置已保存",
    invalidate: inv,
  });
  const reset = useAction(() => api.post(`/servers/${server.id}/ports/${port.id}/usage/reset`), { ok: "流量已清零", invalidate: inv });
  const del = useAction(() => api.del(`/servers/${server.id}/ports/${port.id}`), { ok: "端口已删除", invalidate: inv, onSuccess: onDeleted });

  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <div className="grid2">
        <Field label="监听端口">
          <Input value={port.num} disabled className="font-mono" />
        </Field>
        <Field label="对外端口" hint="经过 NAT 时用户实际访问的端口，留空同监听端口">
          <NumberInput value={ext} onChange={setExt} placeholder={String(port.num)} />
        </Field>
      </div>
      <Field label="备注">
        <Input value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="例如：客户 A 的香港中转" />
      </Field>
      <Switch checked={active} onChange={setActive} label="启用端口（关闭后转发会停止，配置保留）" />
      <fieldset className="stack rounded-box border border-line p-3.5 pt-2">
        <legend className="px-1 text-[12.5px] font-[560] text-ink-2">到期、配额与限速</legend>
        <LimitsEditor value={limits} onChange={setLimits} speed />
      </fieldset>
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        <div className="flex gap-2">
          <Button
            variant="danger"
            onClick={async () => {
              if (await confirm({ title: `清零 ${portNum(port)} 端口的流量？`, body: "已用流量会归零，配额重新计算。", confirm: "清零流量", danger: true })) reset.mutate();
            }}
          >
            清零流量
          </Button>
          <Button
            variant="danger"
            onClick={async () => {
              if (await confirm({ title: `删除 ${portNum(port)} 端口？`, body: "端口上的转发会一并停止并删除，流量记录也会清除。", confirm: "删除端口", danger: true })) del.mutate();
            }}
          >
            <IconTrash /> 删除端口
          </Button>
        </div>
        <Button type="submit" variant="primary" loading={save.isPending}>
          保存端口设置
        </Button>
      </div>
    </form>
  );
}

function PortUsers({ server, port }: { server: Server; port: Port }) {
  const users = useUsers();
  const [uid, setUid] = useState("");
  const inv = [["ports", server.id], ["serverUsers", server.id], ["users"]];
  const add = useAction((id: number) => api.post(`/servers/${server.id}/ports/${port.id}/users`, { user_id: id }), {
    ok: "已分配",
    invalidate: inv,
    onSuccess: () => setUid(""),
  });
  const remove = useAction((id: number) => api.del(`/servers/${server.id}/ports/${port.id}/users/${id}`), { ok: "已取消分配", invalidate: inv });
  const assigned = new Set((port.users ?? []).map((u) => u.user_id));
  const candidates = (users.data ?? []).filter((u) => !assigned.has(u.id) && u.is_active);

  return (
    <div className="stack">
      <p className="text-[13px] text-muted">分配后用户可以在自己的面板里查看流量、修改转发。分配端口会同时把用户加入这台服务器。</p>
      <div className="flex gap-2">
        <Select
          value={uid}
          onChange={(e) => setUid(e.target.value)}
          aria-label="选择用户"
          options={[{ value: "", label: users.isLoading ? "加载用户…" : "选择要分配的用户" }, ...candidates.map((u) => ({ value: u.id, label: u.notes ? `${u.email}（${u.notes}）` : u.email }))]}
        />
        <Button variant="primary" disabled={!uid} loading={add.isPending} onClick={() => add.mutate(Number(uid))}>
          分配
        </Button>
      </div>
      {(port.users ?? []).length === 0 ? (
        <Empty icon={<IconUsers />} title="还没有分配用户">
          只有管理员可以管理这个端口。
        </Empty>
      ) : (
        <ul className="rounded-box border border-line">
          {port.users!.map((u) => (
            <li key={u.user_id} className="flex items-center justify-between gap-3 border-b border-line px-3.5 py-2.5 last:border-0">
              <div className="min-w-0">
                <div className="truncate font-[560]">{u.email}</div>
                {u.notes && <div className="text-[12px] text-muted">{u.notes}</div>}
              </div>
              <Button size="sm" variant="ghost" className="text-bad" loading={remove.isPending && remove.variables === u.user_id} onClick={() => remove.mutate(u.user_id)}>
                取消分配
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function RuleLog({ server, port }: { server: Server; port: Port }) {
  const q = useQuery({
    queryKey: ["rulelog", server.id, port.id],
    queryFn: () => api.get<{ status: string; error: string | null; log: string; updated_at: number | null }>(`/servers/${server.id}/ports/${port.id}/rule/log`),
  });
  if (q.isLoading) return <Loading />;
  const d = q.data;
  return (
    <div className="stack">
      <div className="row between">
        <span className="text-[12.5px] text-muted">最近一次部署：{fmtAgo(d?.updated_at)}</span>
        <Button size="sm" onClick={() => q.refetch()} loading={q.isFetching}>
          <IconRefresh /> 刷新
        </Button>
      </div>
      {d?.error && <div className="err-box">{d.error}</div>}
      <pre className={cls("max-h-[60dvh] overflow-auto rounded-box border border-line bg-sunken p-3.5 font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-all", !d?.log && "text-muted")}>
        {d?.log || "暂无日志"}
      </pre>
    </div>
  );
}

// ---------------------------------------------------------------- 添加端口

export function AddPortModal({ server, open, onClose, onCreated }: { server: Server; open: boolean; onClose: () => void; onCreated: (p?: Port) => void }) {
  const [mode, setMode] = useState<"one" | "batch">("one");
  const [num, setNum] = useState<number | "">("");
  const [ext, setExt] = useState<number | "">("");
  const [notes, setNotes] = useState("");
  const [range, setRange] = useState<{ start: number | ""; end: number | "" }>({ start: "", end: "" });
  const [limits, setLimits] = useState<Limits>({});
  const inv = [["ports", server.id], ["server", server.id], ["servers"]];

  const one = useAction(() => api.post<Port>(`/servers/${server.id}/ports`, { num, external_num: ext === "" ? null : ext, notes: notes || null, config: limits }), {
    ok: (p) => `已添加端口 ${portNum(p)}`,
    invalidate: inv,
    onSuccess: (p) => {
      setNum("");
      setExt("");
      setNotes("");
      setLimits({});
      onCreated(p);
    },
  });
  const batch = useAction(() => api.post<{ created: number; skipped: number }>(`/servers/${server.id}/ports/batch`, { start: range.start, end: range.end, notes: notes || null }), {
    ok: (r) => `已添加 ${r.created} 个端口${r.skipped ? `，跳过 ${r.skipped} 个已存在的` : ""}`,
    invalidate: inv,
    onSuccess: () => onCreated(),
  });
  const pending = one.isPending || batch.isPending;

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="添加端口"
      footer={
        <>
          <Button onClick={onClose}>取消</Button>
          <Button variant="primary" type="submit" form="add-port" loading={pending}>
            添加端口
          </Button>
        </>
      }
    >
      <form
        id="add-port"
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (mode === "one") one.mutate();
          else batch.mutate();
        }}
      >
        <Segmented value={mode} onChange={setMode} options={[{ value: "one", label: "单个端口" }, { value: "batch", label: "批量添加" }]} />
        {mode === "one" ? (
          <>
            <div className="grid2">
              <Field label="监听端口">
                <NumberInput required value={num} onChange={setNum} placeholder="10000" data-autofocus />
              </Field>
              <Field label="对外端口" hint="NAT 机器才需要">
                <NumberInput value={ext} onChange={setExt} placeholder="同监听端口" />
              </Field>
            </div>
            <Field label="备注">
              <Input value={notes} onChange={(e) => setNotes(e.target.value)} />
            </Field>
            <details className="rounded-box border border-line px-3.5 py-2.5 [&[open]>summary]:mb-3">
              <summary className="text-[13px] text-ink-2">到期、配额与限速（可选）</summary>
              <LimitsEditor value={limits} onChange={setLimits} speed />
            </details>
          </>
        ) : (
          <>
            <div className="grid2">
              <Field label="起始端口">
                <NumberInput required value={range.start} onChange={(n) => setRange({ ...range, start: n })} placeholder="20000" />
              </Field>
              <Field label="结束端口" hint="一次最多 2000 个，已存在的会跳过">
                <NumberInput required value={range.end} onChange={(n) => setRange({ ...range, end: n })} placeholder="20099" />
              </Field>
            </div>
            <Field label="备注">
              <Input value={notes} onChange={(e) => setNotes(e.target.value)} />
            </Field>
          </>
        )}
      </form>
    </Modal>
  );
}
